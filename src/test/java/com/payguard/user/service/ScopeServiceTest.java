package com.payguard.user.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.payguard.user.domain.AppUser;
import com.payguard.user.domain.Merchant;
import com.payguard.user.domain.Role;
import org.junit.jupiter.api.Test;

class ScopeServiceTest {

    private final ScopeService scopes = new ScopeService();

    @Test
    void merchantAdminReceivesWriteAndReviewScopes() {
        AppUser user = new AppUser(new Merchant("Acme"), "admin@acme.test");
        user.getRoles().add(Role.MERCHANT_ADMIN);

        assertThat(scopes.scopesFor(user))
                .containsExactlyInAnyOrder(
                        "payments:read",
                        "payments:write",
                        "payment:review",
                        "merchant:write");
    }

    @Test
    void analystCanReviewButNotWritePayments() {
        AppUser user = new AppUser(new Merchant("Acme"), "analyst@acme.test");
        user.getRoles().add(Role.MERCHANT_ANALYST);

        assertThat(scopes.scopesFor(user)).containsExactlyInAnyOrder("payments:read", "payment:review");
        assertThat(scopes.scopesFor(user)).doesNotContain("payments:write");
    }

    @Test
    void platformAdminReceivesPlatformScope() {
        AppUser user = new AppUser(new Merchant("Ops"), "ops@payguard.test");
        user.getRoles().add(Role.PLATFORM_ADMIN);

        assertThat(scopes.scopesFor(user)).contains("platform:admin", "payments:write", "payment:review");
    }
}
