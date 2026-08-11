package com.payguard.user.controller;

import com.payguard.user.service.JwtKeyService;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Operator entry point for signing-key rotation.
 *
 * <p>Authorisation moved from a hand-rolled {@code roles} claim check to {@code @PreAuthorize}. The
 * old code dereferenced {@code @AuthenticationPrincipal Jwt} unconditionally, so a caller
 * authenticated with the internal service token — the intended automation path for this endpoint —
 * hit a {@code NullPointerException} and a 500 rather than rotating or being cleanly rejected.
 */
@RestController
@RequestMapping("/internal/v1/keys")
public class KeyRotationController {

    private final JwtKeyService keys;

    public KeyRotationController(JwtKeyService keys) {
        this.keys = keys;
    }

    @PostMapping("/rotate")
    @PreAuthorize("hasAuthority('SCOPE_platform:admin') or hasRole('INTERNAL_SERVICE')")
    public ResponseEntity<Map<String, String>> rotate() {
        return ResponseEntity.ok(Map.of("kid", keys.rotate().getKeyID()));
    }

    /** Drops rotated-out keys whose verification grace has lapsed from JWKS. */
    @PostMapping("/purge")
    @PreAuthorize("hasAuthority('SCOPE_platform:admin') or hasRole('INTERNAL_SERVICE')")
    public ResponseEntity<Map<String, Integer>> purge() {
        return ResponseEntity.ok(Map.of("purged", keys.purgeExpiredKeys()));
    }
}
