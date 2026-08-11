package com.payguard.user.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/**
 * A persisted JWT signing key, shared by every replica.
 *
 * <p>The private key is stored wrapped by an external key-management data key, never in cleartext.
 * Persisting the ring is what makes horizontal scaling and rotation correct: any pod can verify a
 * token any other pod signed, and a restart no longer invalidates outstanding access tokens.
 */
@Entity
@Table(name = "signing_keys")
public class SigningKey {

    public enum Status {
        /** The one key currently used to sign new tokens. */
        ACTIVE,
        /** No longer signs, but still published in JWKS so outstanding tokens verify. */
        RETIRING,
        /** Past the access-token lifetime; no longer published. */
        RETIRED
    }

    @Id
    @Column(name = "kid", nullable = false, updatable = false, length = 64)
    private String kid;

    @Column(name = "public_jwk", nullable = false, columnDefinition = "text")
    private String publicJwk;

    @Column(name = "wrapped_private_key", nullable = false, columnDefinition = "text")
    private String wrappedPrivateKey;

    @Column(name = "key_wrap_id", nullable = false)
    private String keyWrapId;

    @Column(name = "algorithm", nullable = false, length = 16)
    private String algorithm;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 16)
    private Status status;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "activated_at")
    private Instant activatedAt;

    @Column(name = "retired_at")
    private Instant retiredAt;

    protected SigningKey() {
    }

    public SigningKey(
            String kid, String publicJwk, String wrappedPrivateKey, String keyWrapId, Status status) {
        this.kid = kid;
        this.publicJwk = publicJwk;
        this.wrappedPrivateKey = wrappedPrivateKey;
        this.keyWrapId = keyWrapId;
        this.algorithm = "RS256";
        this.status = status;
        this.createdAt = Instant.now();
        this.activatedAt = status == Status.ACTIVE ? this.createdAt : null;
    }

    public String getKid() {
        return kid;
    }

    public String getPublicJwk() {
        return publicJwk;
    }

    public String getWrappedPrivateKey() {
        return wrappedPrivateKey;
    }

    public String getKeyWrapId() {
        return keyWrapId;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public Status getStatus() {
        return status;
    }

    public Instant getRetiredAt() {
        return retiredAt;
    }

    public void activate() {
        status = Status.ACTIVE;
        activatedAt = Instant.now();
    }

    /** Stops signing with this key while keeping it verifiable for existing tokens. */
    public void beginRetiring(Instant verifiableUntil) {
        status = Status.RETIRING;
        retiredAt = verifiableUntil;
    }

    public void retire() {
        status = Status.RETIRED;
        if (retiredAt == null) {
            retiredAt = Instant.now();
        }
    }
}
