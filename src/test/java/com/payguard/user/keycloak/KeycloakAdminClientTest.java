package com.payguard.user.keycloak;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.verify;
import static org.assertj.core.api.Assertions.assertThat;

import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import com.payguard.user.config.UserProperties;
import com.payguard.user.domain.AppUser;
import com.payguard.user.domain.Merchant;
import com.payguard.user.domain.Role;
import com.payguard.user.service.ScopeService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;

@WireMockTest
class KeycloakAdminClientTest {

    private KeycloakAdminClient client;

    @BeforeEach
    void setUp(WireMockRuntimeInfo wm) {
        UserProperties properties = new UserProperties();
        properties.getKeycloak().setUrl(wm.getHttpBaseUrl());
        properties.getKeycloak().setRealm("payguard");
        properties.getKeycloak().setAdminClientId("payguard-admin");
        properties.getKeycloak().setAdminClientSecret("secret");

        stubFor(post(urlEqualTo("/realms/payguard/protocol/openid-connect/token"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"access_token\":\"admin-token\",\"expires_in\":300}")));

        client = new KeycloakAdminClient(properties, new ScopeService(), RestClient.builder());
    }

    @Test
    void provisionCreatesUserAndAssignsRoles(WireMockRuntimeInfo wm) {
        Merchant merchant = new Merchant("Acme");
        AppUser user = new AppUser(merchant, "admin@acme.test");
        user.getRoles().add(Role.MERCHANT_ADMIN);

        stubFor(post(urlEqualTo("/admin/realms/payguard/users"))
                .willReturn(aResponse()
                        .withStatus(201)
                        .withHeader("Location", wm.getHttpBaseUrl() + "/admin/realms/payguard/users/kc-user-1")
                        .withBody("")));

        stubFor(post(urlEqualTo("/admin/realms/payguard/users/kc-user-1/role-mappings/realm"))
                .willReturn(aResponse().withStatus(204).withBody("")));

        String keycloakUserId = client.provision(user, "TestPassword123!");

        assertThat(keycloakUserId).isEqualTo("kc-user-1");
        verify(postRequestedFor(urlEqualTo("/admin/realms/payguard/users"))
                .withHeader("Authorization", equalTo("Bearer admin-token"))
                .withRequestBody(containing("payguard_user_id"))
                .withRequestBody(containing("merchant_id"))
                .withRequestBody(containing("payments:read")));
    }
}
