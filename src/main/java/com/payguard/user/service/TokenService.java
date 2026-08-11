package com.payguard.user.service;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.payguard.user.config.UserProperties;
import com.payguard.user.domain.AppUser;
import com.payguard.user.domain.Role;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;

/** Mints signed access tokens against the shared key ring. */
@Service
public class TokenService {

    /** Granted to every authenticated merchant user. */
    private static final String SCOPE_PAYMENTS_READ = "payments:read";

    private static final String SCOPE_PAYMENTS_WRITE = "payments:write";

    /**
     * Required by the manual review endpoints in payment-service.
     *
     * <p>Previously every token carried a hardcoded {@code "payments:read payments:write"} and
     * nothing ever issued this scope, so {@code POST /v1/transactions/{id}/approve} and
     * {@code /reject} were unreachable for every user — the held-transaction queue could be listed
     * but never cleared.
     */
    private static final String SCOPE_PAYMENT_REVIEW = "payment:review";

    private static final String SCOPE_MERCHANT_WRITE = "merchant:write";

    /** Guards cross-merchant endpoints such as the reconciliation run listing. */
    private static final String SCOPE_PLATFORM_ADMIN = "platform:admin";

    private final UserProperties properties;
    private final JwtKeyService keys;

    public TokenService(UserProperties properties, JwtKeyService keys) {
        this.properties = properties;
        this.keys = keys;
    }

    public String access(AppUser user) {
        try {
            Instant now = Instant.now();
            RSAKey key = keys.active();

            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .issuer(properties.getJwt().getIssuer())
                    .subject(user.getId().toString())
                    .jwtID(UUID.randomUUID().toString())
                    .claim("merchant_id", user.getMerchant().getId().toString())
                    .claim("merchant_tier", user.getMerchant().getTier())
                    .claim("roles", user.getRoles().stream().map(Enum::name).toList())
                    .claim("scope", String.join(" ", scopesFor(user)))
                    .issueTime(Date.from(now))
                    .notBeforeTime(Date.from(now))
                    .expirationTime(Date.from(now.plusSeconds(properties.getJwt().getExpirySeconds())))
                    .build();

            SignedJWT jwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.RS256)
                            .keyID(key.getKeyID())
                            .build(),
                    claims);
            jwt.sign(new RSASSASigner(key.toPrivateKey()));
            return jwt.serialize();
        } catch (Exception ex) {
            throw new IllegalStateException("failed to mint access token", ex);
        }
    }

    /**
     * Derives scopes from the user's roles.
     *
     * <p>Kept package-private rather than inlined so the role-to-scope mapping is directly testable
     * — it is the only thing standing between an analyst and another merchant's money movement.
     */
    static Set<String> scopesFor(AppUser user) {
        Set<String> scopes = new LinkedHashSet<>();
        scopes.add(SCOPE_PAYMENTS_READ);

        for (Role role : user.getRoles()) {
            switch (role) {
                case MERCHANT_ADMIN -> {
                    scopes.add(SCOPE_PAYMENTS_WRITE);
                    scopes.add(SCOPE_PAYMENT_REVIEW);
                    scopes.add(SCOPE_MERCHANT_WRITE);
                }
                case MERCHANT_ANALYST -> scopes.add(SCOPE_PAYMENT_REVIEW);
                case PLATFORM_ADMIN -> {
                    scopes.add(SCOPE_PAYMENTS_WRITE);
                    scopes.add(SCOPE_PAYMENT_REVIEW);
                    scopes.add(SCOPE_MERCHANT_WRITE);
                    scopes.add(SCOPE_PLATFORM_ADMIN);
                }
            }
        }
        return scopes;
    }
}
