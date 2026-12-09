package com.payguard.user.config;

import java.util.Arrays;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/** ADR-007: blank internal token is allowed only on the local profile. */
@Component
public class InternalTokenStartupValidator implements ApplicationRunner {

    private final Environment environment;
    private final UserProperties properties;

    public InternalTokenStartupValidator(Environment environment, UserProperties properties) {
        this.environment = environment;
        this.properties = properties;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (StringUtils.hasText(properties.getInternal().getServiceToken())) {
            return;
        }
        boolean local = Arrays.asList(environment.getActiveProfiles()).contains("local");
        if (!local) {
            throw new IllegalStateException(
                    "PAYGUARD_INTERNAL_SERVICE_TOKEN is required outside the local profile (ADR-007)");
        }
    }
}
