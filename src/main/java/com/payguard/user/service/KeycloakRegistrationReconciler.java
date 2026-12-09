package com.payguard.user.service;

import com.payguard.user.domain.AppUser;
import com.payguard.user.repository.UserRepository;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Finds users whose Keycloak provisioning never completed and surfaces them. Password is not stored
 * after registration, so this job cannot safely re-provision; it counts and logs for operators.
 */
@Component
public class KeycloakRegistrationReconciler {

    private static final Logger log = LoggerFactory.getLogger(KeycloakRegistrationReconciler.class);

    private final UserRepository users;
    private final Counter orphanCounter;

    public KeycloakRegistrationReconciler(UserRepository users, MeterRegistry meterRegistry) {
        this.users = users;
        this.orphanCounter = Counter.builder("user.keycloak.orphan")
                .description("App users with no keycloak_user_id")
                .register(meterRegistry);
    }

    @Scheduled(fixedDelayString = "${payguard.keycloak.reconcile-ms:60000}")
    public void reconcile() {
        List<AppUser> orphans = users.findByKeycloakUserIdIsNull();
        for (AppUser orphan : orphans) {
            orphanCounter.increment();
            log.warn(
                    "Keycloak orphan userId={} email={} merchantId={} — password unavailable for auto-provision",
                    orphan.getId(),
                    orphan.getEmail(),
                    orphan.getMerchant().getId());
        }
    }
}
