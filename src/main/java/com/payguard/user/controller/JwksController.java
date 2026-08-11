package com.payguard.user.controller;

import com.payguard.user.service.JwtKeyService;
import java.time.Duration;
import java.util.Map;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Publishes the public half of the signing ring for the other services' resource servers. */
@RestController
public class JwksController {

    /**
     * Resource servers cache JWKS keyed by this header. Five minutes sits well inside the rotation
     * verification grace, so a rotated-in key is picked up before any token signed with it arrives,
     * without a JWKS fetch per request.
     */
    private static final Duration CACHE_TTL = Duration.ofMinutes(5);

    private final JwtKeyService keys;

    public JwksController(JwtKeyService keys) {
        this.keys = keys;
    }

    @GetMapping("/.well-known/jwks.json")
    public ResponseEntity<Map<String, Object>> jwks() {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(CACHE_TTL).cachePublic())
                .body(keys.publicJwks());
    }
}
