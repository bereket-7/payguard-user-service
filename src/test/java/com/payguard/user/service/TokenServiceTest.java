package com.payguard.user.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.payguard.user.domain.AppUser;
import com.payguard.user.domain.Merchant;
import com.payguard.user.domain.Role;
import org.junit.jupiter.api.Test;

class TokenServiceTest {

    @Test
    void merchantAdminReceivesWriteAndReviewScopes() {
        AppUser user = new AppUser(new Merchant("Acme"), "admin@acme.test", "hash");
        user.getRoles().add(Role.MERCHANT_ADMIN);

        assertThat(TokenService.scopesFor(user))
                .containsExactlyInAnyOrder(
                        "payments:read",
                        "payments:write",
                        "payment:review",
                        "merchant:write");
    }

    @Test
    void analystCanReviewButNotWritePayments() {
        AppUser user = new AppUser(new Merchant("Acme"), "analyst@acme.test", "hash");
        user.getRoles().add(Role.MERCHANT_ANALYST);

        assertThat(TokenService.scopesFor(user)).containsExactlyInAnyOrder("payments:read", "payment:review");
        assertThat(TokenService.scopesFor(user)).doesNotContain("payments:write");
    }

    @Test
    void platformAdminReceivesPlatformScope() {
        AppUser user = new AppUser(new Merchant("Ops"), "ops@payguard.test", "hash");
        user.getRoles().add(Role.PLATFORM_ADMIN);

        assertThat(TokenService.scopesFor(user)).contains("platform:admin", "payments:write", "payment:review");
    }
}
