package com.payguard.user.controller;

import com.payguard.user.domain.Merchant;
import com.payguard.user.dto.NotificationPreferencesResponse;
import com.payguard.user.repository.MerchantRepository;
import com.payguard.user.security.InternalServiceTokenFilter;
import java.util.List;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/internal/v1")
public class InternalMerchantController {

    private final MerchantRepository merchants;

    public InternalMerchantController(MerchantRepository merchants) {
        this.merchants = merchants;
    }

    @GetMapping("/merchants/{id}/notification-preferences")
    public ResponseEntity<NotificationPreferencesResponse> preferences(@PathVariable UUID id) {
        if (!isAuthorizedForMerchant(id)) {
            return ResponseEntity.notFound().build();
        }
        Merchant merchant = merchants.findById(id).orElse(null);
        if (merchant == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(NotificationPreferencesResponse.fromMerchantFlags(
                merchant.isEmailNotifications(), merchant.isSmsNotifications()));
    }

    private boolean isAuthorizedForMerchant(UUID merchantId) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null) {
            return false;
        }
        if (InternalServiceTokenFilter.PRINCIPAL.equals(authentication.getPrincipal())) {
            return authentication.getAuthorities().stream()
                    .anyMatch(authority -> InternalServiceTokenFilter.ROLE.equals(authority.getAuthority()));
        }
        if (authentication.getPrincipal() instanceof Jwt jwt) {
            if (merchantId.toString().equals(jwt.getClaimAsString("merchant_id"))) {
                return true;
            }
            List<String> roles = jwt.getClaimAsStringList("roles");
            return roles != null && roles.contains("PLATFORM_ADMIN");
        }
        return false;
    }
}
