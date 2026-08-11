package com.payguard.user.controller;

import com.payguard.user.domain.Merchant;
import com.payguard.user.domain.Role;
import com.payguard.user.keycloak.KeycloakAdminClient;
import com.payguard.user.repository.MerchantRepository;
import com.payguard.user.repository.UserRepository;
import jakarta.transaction.Transactional;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/v1/merchants")
public class MerchantController {

    private final MerchantRepository merchants;
    private final UserRepository users;
    private final KeycloakAdminClient keycloak;

    public MerchantController(MerchantRepository merchants, UserRepository users, KeycloakAdminClient keycloak) {
        this.merchants = merchants;
        this.users = users;
        this.keycloak = keycloak;
    }

    @GetMapping("/{id}")
    public ResponseEntity<?> get(@PathVariable UUID id, @AuthenticationPrincipal Jwt jwt) {
        Merchant merchant = visible(id, jwt);
        return merchant == null ? ResponseEntity.notFound().build() : ResponseEntity.ok(view(merchant));
    }

    @PatchMapping("/{id}")
    @Transactional
    public ResponseEntity<?> patch(@PathVariable UUID id, @RequestBody Patch body, @AuthenticationPrincipal Jwt jwt) {
        Merchant merchant = visible(id, jwt);
        if (merchant == null) {
            return ResponseEntity.notFound().build();
        }
        if (!role(jwt, Role.MERCHANT_ADMIN) && !role(jwt, Role.PLATFORM_ADMIN)) {
            return ResponseEntity.status(403).build();
        }
        boolean tierChanged = false;
        if (body.name() != null) {
            merchant.setName(body.name());
        }
        if (body.tier() != null && role(jwt, Role.PLATFORM_ADMIN)) {
            merchant.setTier(body.tier());
            tierChanged = true;
        }
        if (body.emailNotifications() != null) {
            merchant.setEmailNotifications(body.emailNotifications());
        }
        if (body.smsNotifications() != null) {
            merchant.setSmsNotifications(body.smsNotifications());
        }
        merchants.save(merchant);
        if (tierChanged) {
            users.findByMerchant_Id(id).forEach(keycloak::syncMerchantTier);
        }
        return ResponseEntity.ok(view(merchant));
    }

    private Merchant visible(UUID id, Jwt jwt) {
        Merchant merchant = merchants.findById(id).orElse(null);
        if (merchant == null) {
            return null;
        }
        if (role(jwt, Role.PLATFORM_ADMIN)
                || merchant.getId().toString().equals(jwt.getClaimAsString("merchant_id"))) {
            return merchant;
        }
        return null;
    }

    private boolean role(Jwt jwt, Role role) {
        List<String> roles = jwt.getClaimAsStringList("roles");
        return roles != null && roles.contains(role.name());
    }

    private Map<String, Object> view(Merchant merchant) {
        return Map.of(
                "id", merchant.getId(),
                "name", merchant.getName(),
                "tier", merchant.getTier(),
                "emailNotifications", merchant.isEmailNotifications(),
                "smsNotifications", merchant.isSmsNotifications());
    }

    public record Patch(String name, String tier, Boolean emailNotifications, Boolean smsNotifications) {}
}
