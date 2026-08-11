package com.payguard.user.service;

import com.payguard.user.domain.AppUser;
import com.payguard.user.domain.Role;
import java.util.LinkedHashSet;
import java.util.Set;
import org.springframework.stereotype.Service;

/** Derives OAuth scopes from app-user roles — mirrored into Keycloak user attributes. */
@Service
public class ScopeService {

    private static final String SCOPE_PAYMENTS_READ = "payments:read";
    private static final String SCOPE_PAYMENTS_WRITE = "payments:write";
    private static final String SCOPE_PAYMENT_REVIEW = "payment:review";
    private static final String SCOPE_MERCHANT_WRITE = "merchant:write";
    private static final String SCOPE_PLATFORM_ADMIN = "platform:admin";

    public String scopeClaim(AppUser user) {
        return String.join(" ", scopesFor(user));
    }

    public Set<String> scopesFor(AppUser user) {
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
