package com.payguard.user.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.payguard.user.domain.AppUser;
import com.payguard.user.domain.Merchant;
import com.payguard.user.domain.Role;
import org.junit.jupiter.api.Test;

class ScopeServiceScopesTest {

    private final ScopeService scopes = new ScopeService();

    @Test
    void everyAuthenticatedUserCanReadPayments() {
        AppUser user = new AppUser(new Merchant("Acme"), "user@acme.test");

        assertThat(scopes.scopesFor(user)).containsExactly("payments:read");
    }

    @Test
    void merchantAdminAndAnalystCombineScopesWithoutDuplicates() {
        AppUser user = new AppUser(new Merchant("Acme"), "power@acme.test");
        user.getRoles().add(Role.MERCHANT_ADMIN);
        user.getRoles().add(Role.MERCHANT_ANALYST);

        assertThat(scopes.scopesFor(user))
                .containsExactlyInAnyOrder(
                        "payments:read",
                        "payments:write",
                        "payment:review",
                        "merchant:write");
    }

    @Test
    void platformAdminIncludesMerchantWriteAndReview() {
        AppUser user = new AppUser(new Merchant("Ops"), "admin@payguard.test");
        user.getRoles().add(Role.PLATFORM_ADMIN);

        assertThat(scopes.scopesFor(user))
                .contains("platform:admin", "merchant:write", "payment:review", "payments:write");
    }

    @Test
    void analystDoesNotReceiveMerchantWrite() {
        AppUser user = new AppUser(new Merchant("Acme"), "view@acme.test");
        user.getRoles().add(Role.MERCHANT_ANALYST);

        assertThat(scopes.scopesFor(user)).doesNotContain("merchant:write", "payments:write");
    }

    @Test
    void adminDoesNotReceivePlatformAdminUnlessExplicitlyGranted() {
        AppUser user = new AppUser(new Merchant("Acme"), "owner@acme.test");
        user.getRoles().add(Role.MERCHANT_ADMIN);

        assertThat(scopes.scopesFor(user)).doesNotContain("platform:admin");
    }

    @Test
    void scopeClaimIsSpaceSeparated() {
        AppUser user = new AppUser(new Merchant("Acme"), "admin@acme.test");
        user.getRoles().add(Role.MERCHANT_ADMIN);

        assertThat(scopes.scopeClaim(user))
                .isEqualTo("payments:read payments:write payment:review merchant:write");
    }
}
