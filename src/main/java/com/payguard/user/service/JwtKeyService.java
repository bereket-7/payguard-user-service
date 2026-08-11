package com.payguard.user.service;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.payguard.user.domain.SigningKey;
import com.payguard.user.repository.SigningKeyRepository;
import com.payguard.user.security.KeyWrapper;
import jakarta.persistence.EntityManager;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The shared JWT signing key ring.
 *
 * <p>Keys used to be generated in-memory in the constructor, which broke in three ways as soon as
 * there was more than one pod or one restart:
 *
 * <ul>
 *   <li>Pod A signed tokens with a key pod B had never seen, so B rejected them.
 *   <li>Every restart generated a fresh ring, silently invalidating all outstanding access tokens.
 *   <li>{@code POST /internal/v1/keys/rotate} only rotated the single pod that served the request.
 * </ul>
 *
 * <p>The ring now lives in Postgres. Private key material is wrapped by {@link KeyWrapper} so a
 * database dump alone yields nothing usable. Bootstrap and rotation take a Postgres advisory lock
 * so concurrent replicas cannot both create an ACTIVE key — a plain {@code SELECT ... FOR UPDATE}
 * cannot help here because there is no row to lock on an empty ring.
 */
@Service
public class JwtKeyService {

    private static final Logger log = LoggerFactory.getLogger(JwtKeyService.class);

    /** Advisory-lock namespace shared with the other PayGuard services ("PGRD"). */
    private static final int LOCK_NAMESPACE = 0x50475244;

    /** Advisory-lock key for the signing ring. */
    private static final int RING_LOCK_KEY = 1;

    private static final int KEY_SIZE_BITS = 2048;

    /**
     * Verification keys are consulted on every authenticated request; re-reading the ring per token
     * would add a database round trip and an unwrap to each one. A short TTL keeps rotation
     * propagating to other replicas within seconds without that cost.
     */
    private static final Duration CACHE_TTL = Duration.ofSeconds(30);

    private final SigningKeyRepository repository;
    private final KeyWrapper keyWrapper;
    private final EntityManager entityManager;
    private final TransactionTemplate requiresNew;

    /**
     * How long a rotated-out key keeps verifying: one full access-token lifetime plus slack, so a
     * token minted moments before a rotation still verifies until it expires on its own.
     */
    private final Duration verificationGrace;

    private volatile CachedRing cache = CachedRing.EMPTY;

    public JwtKeyService(
            SigningKeyRepository repository,
            KeyWrapper keyWrapper,
            EntityManager entityManager,
            PlatformTransactionManager transactionManager,
            @Value("${payguard.jwt.expiry-seconds:3600}") long accessTokenSeconds) {
        this.repository = repository;
        this.keyWrapper = keyWrapper;
        this.entityManager = entityManager;
        this.requiresNew = new TransactionTemplate(transactionManager);
        // Key creation must survive a caller rollback; a login that fails after minting a key
        // should not take the ring down with it.
        this.requiresNew.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.verificationGrace = Duration.ofSeconds(accessTokenSeconds).plus(Duration.ofMinutes(5));
    }

    /** The key new tokens are signed with, creating the ring on first use. */
    public RSAKey active() {
        return ring().signer();
    }

    /**
     * Every key a token may legitimately be signed by, for {@code kid}-based selection at
     * verification time.
     */
    public List<JWK> verificationKeys() {
        return ring().verification();
    }

    public Map<String, Object> publicJwks() {
        return new JWKSet(verificationKeys()).toJSONObject();
    }

    /**
     * Promotes a freshly generated key to ACTIVE and demotes the current one to RETIRING.
     *
     * <p>The outgoing key stays in JWKS until the verification grace elapses, so rotation never
     * invalidates tokens that are still within their lifetime.
     */
    public RSAKey rotate() {
        RSAKey rotated = requiresNew.execute(status -> {
            lockRing();
            Instant now = Instant.now();

            repository
                    .findFirstByStatus(SigningKey.Status.ACTIVE)
                    .ifPresent(previous -> previous.beginRetiring(now.plus(verificationGrace)));
            // Hibernate orders inserts ahead of updates within a flush, so the demotion must reach
            // the database before the new ACTIVE row or the single-active partial unique index
            // rejects the insert.
            repository.flush();

            repository.findExpiredRetiring(now).forEach(SigningKey::retire);

            SigningKey next = repository.save(generate(SigningKey.Status.ACTIVE));
            log.info("Rotated JWT signing key; new kid={}", next.getKid());
            return toPrivateJwk(next);
        });

        invalidate();
        return rotated;
    }

    /** Drops RETIRING keys whose grace window has passed out of JWKS. */
    public int purgeExpiredKeys() {
        Integer purged = requiresNew.execute(status -> {
            List<SigningKey> expired = repository.findExpiredRetiring(Instant.now());
            expired.forEach(SigningKey::retire);
            return expired.size();
        });
        if (purged != null && purged > 0) {
            invalidate();
        }
        return purged == null ? 0 : purged;
    }

    private void invalidate() {
        cache = CachedRing.EMPTY;
    }

    private CachedRing ring() {
        Instant now = Instant.now();
        CachedRing current = cache;
        if (current.isFresh(now)) {
            return current;
        }
        return reload(now);
    }

    private synchronized CachedRing reload(Instant now) {
        CachedRing current = cache;
        if (current.isFresh(now)) {
            // Another thread refreshed while this one waited on the monitor.
            return current;
        }

        CachedRing loaded = requiresNew.execute(status -> {
            SigningKey signing = repository
                    .findFirstByStatus(SigningKey.Status.ACTIVE)
                    .orElseGet(this::createActiveKey);

            List<JWK> verification = new ArrayList<>();
            for (SigningKey key : repository.findVerifiable(now)) {
                verification.add(toPublicJwk(key));
            }
            if (verification.isEmpty()) {
                verification.add(toPublicJwk(signing));
            }

            return new CachedRing(toPrivateJwk(signing), List.copyOf(verification), now.plus(CACHE_TTL));
        });

        cache = loaded;
        return loaded;
    }

    /**
     * Creates the first ACTIVE key. Runs under the ring advisory lock so simultaneous cold starts
     * across replicas produce one key rather than a unique-index collision.
     */
    private SigningKey createActiveKey() {
        lockRing();
        return repository.findFirstByStatus(SigningKey.Status.ACTIVE).orElseGet(() -> {
            SigningKey created = repository.save(generate(SigningKey.Status.ACTIVE));
            log.info("Initialised JWT signing ring with kid={}", created.getKid());
            return created;
        });
    }

    private void lockRing() {
        entityManager
                .createNativeQuery("select pg_advisory_xact_lock(:namespace, :key)")
                .setParameter("namespace", LOCK_NAMESPACE)
                .setParameter("key", RING_LOCK_KEY)
                .getSingleResult();
    }

    private SigningKey generate(SigningKey.Status status) {
        try {
            RSAKey generated = new RSAKeyGenerator(KEY_SIZE_BITS)
                    .keyID(UUID.randomUUID().toString())
                    .generate();
            return new SigningKey(
                    generated.getKeyID(),
                    generated.toPublicJWK().toJSONString(),
                    keyWrapper.wrap(generated.toJSONString()),
                    keyWrapper.wrapKeyId(),
                    status);
        } catch (Exception ex) {
            throw new IllegalStateException("failed to generate JWT signing key", ex);
        }
    }

    private RSAKey toPrivateJwk(SigningKey key) {
        try {
            return RSAKey.parse(keyWrapper.unwrap(key.getWrappedPrivateKey()));
        } catch (Exception ex) {
            throw new IllegalStateException("failed to load signing key " + key.getKid(), ex);
        }
    }

    private JWK toPublicJwk(SigningKey key) {
        try {
            return JWK.parse(key.getPublicJwk());
        } catch (Exception ex) {
            throw new IllegalStateException("failed to parse public JWK " + key.getKid(), ex);
        }
    }

    private record CachedRing(RSAKey signer, List<JWK> verification, Instant refreshAt) {

        static final CachedRing EMPTY = new CachedRing(null, List.of(), Instant.EPOCH);

        boolean isFresh(Instant now) {
            return signer != null && refreshAt.isAfter(now);
        }
    }
}
