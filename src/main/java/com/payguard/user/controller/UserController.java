package com.payguard.user.controller;

import com.payguard.user.domain.AppUser;
import com.payguard.user.domain.Merchant;
import com.payguard.user.domain.Role;
import com.payguard.user.keycloak.KeycloakAdminClient;
import com.payguard.user.repository.MerchantRepository;
import com.payguard.user.repository.UserRepository;
import jakarta.transaction.Transactional;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/v1/users")
public class UserController {

    private final UserRepository users;
    private final MerchantRepository merchants;
    private final KeycloakAdminClient keycloak;

    public UserController(UserRepository users, MerchantRepository merchants, KeycloakAdminClient keycloak) {
        this.users = users;
        this.merchants = merchants;
        this.keycloak = keycloak;
    }

    @PostMapping
    @Transactional
    public ResponseEntity<?> invite(@RequestBody Invite req, @AuthenticationPrincipal Jwt jwt) {
        if (!admin(jwt, req.merchantId())) {
            return ResponseEntity.status(403).build();
        }
        if (users.findByEmailIgnoreCase(req.email()).isPresent()) {
            return ResponseEntity.status(409).body(Map.of("error", "email_already_registered"));
        }
        Merchant merchant = merchants.findById(req.merchantId()).orElse(null);
        if (merchant == null) {
            return ResponseEntity.notFound().build();
        }

        AppUser user = new AppUser(merchant, req.email().toLowerCase());
        user.getRoles().add(req.role());
        user = users.save(user);

        String keycloakUserId = keycloak.provision(user, req.password());
        user.setKeycloakUserId(keycloakUserId);
        users.save(user);

        return ResponseEntity.status(201).body(Map.of("id", user.getId()));
    }

    @PatchMapping("/{id}/role")
    @Transactional
    public ResponseEntity<?> role(
            @PathVariable UUID id, @RequestBody ChangeRole req, @AuthenticationPrincipal Jwt jwt) {
        AppUser target = users.findById(id).orElse(null);
        if (target == null || !admin(jwt, target.getMerchant().getId())) {
            return ResponseEntity.notFound().build();
        }
        if (jwt.getSubject().equals(id.toString())) {
            return ResponseEntity.status(403).build();
        }
        target.getRoles().clear();
        target.getRoles().add(req.role());
        users.save(target);
        keycloak.updateUser(target);
        return ResponseEntity.ok(Map.of("id", target.getId(), "role", req.role()));
    }

    private boolean admin(Jwt jwt, UUID merchant) {
        List<String> roles = jwt.getClaimAsStringList("roles");
        return roles != null
                && (roles.contains("PLATFORM_ADMIN")
                        || (roles.contains("MERCHANT_ADMIN")
                                && merchant.toString().equals(jwt.getClaimAsString("merchant_id"))));
    }

    public record Invite(UUID merchantId, @Email String email, @Size(min = 12) String password, Role role) {}

    public record ChangeRole(Role role) {}
}
