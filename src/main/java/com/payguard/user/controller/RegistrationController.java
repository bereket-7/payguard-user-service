package com.payguard.user.controller;

import com.payguard.user.domain.AppUser;
import com.payguard.user.domain.Merchant;
import com.payguard.user.domain.Role;
import com.payguard.user.keycloak.KeycloakAdminClient;
import com.payguard.user.repository.MerchantRepository;
import com.payguard.user.repository.UserRepository;
import jakarta.transaction.Transactional;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/v1/merchants")
public class RegistrationController {

    private final MerchantRepository merchants;
    private final UserRepository users;
    private final KeycloakAdminClient keycloak;

    public RegistrationController(MerchantRepository merchants, UserRepository users, KeycloakAdminClient keycloak) {
        this.merchants = merchants;
        this.users = users;
        this.keycloak = keycloak;
    }

    @PostMapping("/register")
    @Transactional
    public ResponseEntity<?> register(@Valid @RequestBody RegisterRequest request) {
        if (users.findByEmailIgnoreCase(request.email()).isPresent()) {
            return ResponseEntity.status(409).body(Map.of("error", "email_already_registered"));
        }

        Merchant merchant = merchants.save(new Merchant(request.merchantName()));
        AppUser user = new AppUser(merchant, request.email().toLowerCase());
        user.getRoles().add(Role.MERCHANT_ADMIN);
        user = users.save(user);

        try {
            String keycloakUserId = keycloak.provision(user, request.password());
            user.setKeycloakUserId(keycloakUserId);
            users.save(user);
        } catch (KeycloakAdminClient.KeycloakConflictException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new KeycloakAdminClient.KeycloakProvisioningException(
                    "registration failed during Keycloak provisioning", ex);
        }

        return ResponseEntity.status(201)
                .body(Map.of("merchantId", merchant.getId(), "userId", user.getId()));
    }

    public record RegisterRequest(
            @NotBlank String merchantName, @Email String email, @Size(min = 12, max = 128) String password) {}
}
