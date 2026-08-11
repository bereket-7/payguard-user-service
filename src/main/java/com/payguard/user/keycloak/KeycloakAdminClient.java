package com.payguard.user.keycloak;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.payguard.user.config.UserProperties;
import com.payguard.user.domain.AppUser;
import com.payguard.user.domain.Role;
import com.payguard.user.service.ScopeService;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.net.http.HttpClient;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

/** Provisions and syncs PayGuard users in Keycloak via the Admin REST API. */
@Component
public class KeycloakAdminClient {

    private final UserProperties.Keycloak config;
    private final ScopeService scopes;
    private final RestClient rest;
    private final ObjectMapper json;

    private volatile String cachedToken;
    private volatile Instant tokenExpiresAt = Instant.EPOCH;

    public KeycloakAdminClient(UserProperties properties, ScopeService scopes, RestClient.Builder builder) {
        this.config = properties.getKeycloak();
        this.scopes = scopes;
        HttpClient httpClient =
                HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
        this.rest = builder
                .baseUrl(config.getUrl())
                .requestFactory(new JdkClientHttpRequestFactory(httpClient))
                .build();
        this.json = new ObjectMapper();
    }

    public String provision(AppUser user, String rawPassword) {
        String userId = createUser(user, rawPassword);
        assignRealmRoles(userId, user.getRoles());
        return userId;
    }

    public void updateUser(AppUser user) {
        if (user.getKeycloakUserId() == null || user.getKeycloakUserId().isBlank()) {
            throw new IllegalStateException("user has no keycloak_user_id: " + user.getId());
        }
        rest.put()
                .uri(admin("/users/{id}"), user.getKeycloakUserId())
                .headers(h -> h.setBearerAuth(adminToken()))
                .contentType(MediaType.APPLICATION_JSON)
                .body(userPayload(user, null))
                .retrieve()
                .toBodilessEntity();
        syncRoles(user.getKeycloakUserId(), user.getRoles());
    }

    public void syncMerchantTier(AppUser user) {
        updateUser(user);
    }

    private String createUser(AppUser user, String rawPassword) {
        try {
            var response = rest.post()
                    .uri(admin("/users"))
                    .headers(h -> h.setBearerAuth(adminToken()))
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(userPayload(user, rawPassword))
                    .retrieve()
                    .toBodilessEntity();
            String location = response.getHeaders().getLocation() != null
                    ? response.getHeaders().getLocation().toString()
                    : null;
            if (location == null || !location.contains("/users/")) {
                throw new IllegalStateException("Keycloak did not return a user location header");
            }
            return location.substring(location.lastIndexOf('/') + 1);
        } catch (RestClientResponseException ex) {
            if (ex.getStatusCode().value() == 409) {
                throw new KeycloakConflictException("email already registered in Keycloak", ex);
            }
            throw new KeycloakProvisioningException("failed to create Keycloak user", ex);
        }
    }

    private void assignRealmRoles(String keycloakUserId, Iterable<Role> roles) {
        ArrayNode body = json.createArrayNode();
        for (Role role : roles) {
            body.add(roleRepresentation(role.name()));
        }
        if (body.isEmpty()) {
            return;
        }
        rest.post()
                .uri(admin("/users/{id}/role-mappings/realm"), keycloakUserId)
                .headers(h -> h.setBearerAuth(adminToken()))
                .contentType(MediaType.APPLICATION_JSON)
                .body(body)
                .retrieve()
                .toBodilessEntity();
    }

    private void syncRoles(String keycloakUserId, Iterable<Role> desired) {
        Set<String> desiredNames = new HashSet<>();
        for (Role role : desired) {
            desiredNames.add(role.name());
        }

        JsonNode current = rest.get()
                .uri(admin("/users/{id}/role-mappings/realm"), keycloakUserId)
                .headers(h -> h.setBearerAuth(adminToken()))
                .retrieve()
                .body(JsonNode.class);

        ArrayNode toRemove = json.createArrayNode();
        Set<String> currentPayguardRoles = new HashSet<>();
        if (current != null && current.isArray()) {
            for (JsonNode role : current) {
                String name = role.path("name").asText();
                if (isPayguardRole(name)) {
                    currentPayguardRoles.add(name);
                    if (!desiredNames.contains(name)) {
                        toRemove.add(role);
                    }
                }
            }
        }
        if (!toRemove.isEmpty()) {
            rest.method(org.springframework.http.HttpMethod.DELETE)
                    .uri(admin("/users/{id}/role-mappings/realm"), keycloakUserId)
                    .headers(h -> h.setBearerAuth(adminToken()))
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(toRemove)
                    .retrieve()
                    .toBodilessEntity();
        }

        ArrayNode toAdd = json.createArrayNode();
        for (String name : desiredNames) {
            if (!currentPayguardRoles.contains(name)) {
                toAdd.add(roleRepresentation(name));
            }
        }
        if (!toAdd.isEmpty()) {
            rest.post()
                    .uri(admin("/users/{id}/role-mappings/realm"), keycloakUserId)
                    .headers(h -> h.setBearerAuth(adminToken()))
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(toAdd)
                    .retrieve()
                    .toBodilessEntity();
        }
    }

    private ObjectNode userPayload(AppUser user, String rawPassword) {
        ObjectNode body = json.createObjectNode();
        body.put("username", user.getEmail());
        body.put("email", user.getEmail());
        body.put("enabled", true);
        body.put("emailVerified", true);

        ObjectNode attributes = json.createObjectNode();
        putAttribute(attributes, "payguard_user_id", user.getId().toString());
        putAttribute(attributes, "merchant_id", user.getMerchant().getId().toString());
        putAttribute(attributes, "merchant_tier", user.getMerchant().getTier());
        putAttribute(attributes, "scope", scopes.scopeClaim(user));
        body.set("attributes", attributes);

        if (rawPassword != null) {
            ArrayNode credentials = json.createArrayNode();
            ObjectNode password = json.createObjectNode();
            password.put("type", "password");
            password.put("value", rawPassword);
            password.put("temporary", false);
            credentials.add(password);
            body.set("credentials", credentials);
        }
        return body;
    }

    private void putAttribute(ObjectNode attributes, String key, String value) {
        ArrayNode values = json.createArrayNode();
        values.add(value);
        attributes.set(key, values);
    }

    private ObjectNode roleRepresentation(String roleName) {
        ObjectNode role = json.createObjectNode();
        role.put("name", roleName);
        return role;
    }

    private boolean isPayguardRole(String name) {
        return Role.MERCHANT_ADMIN.name().equals(name)
                || Role.MERCHANT_ANALYST.name().equals(name)
                || Role.PLATFORM_ADMIN.name().equals(name);
    }

    private String adminToken() {
        if (cachedToken != null && Instant.now().isBefore(tokenExpiresAt.minusSeconds(30))) {
            return cachedToken;
        }
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "client_credentials");
        form.add("client_id", config.getAdminClientId());
        form.add("client_secret", config.getAdminClientSecret());

        JsonNode token = rest.post()
                .uri("/realms/{realm}/protocol/openid-connect/token", config.getRealm())
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form)
                .retrieve()
                .body(JsonNode.class);

        if (token == null || !token.hasNonNull("access_token")) {
            throw new KeycloakProvisioningException("Keycloak token response missing access_token");
        }
        cachedToken = token.get("access_token").asText();
        int expiresIn = token.path("expires_in").asInt(60);
        tokenExpiresAt = Instant.now().plusSeconds(expiresIn);
        return cachedToken;
    }

    private String admin(String path) {
        return "/admin/realms/" + config.getRealm() + path;
    }

    public static class KeycloakProvisioningException extends RuntimeException {
        public KeycloakProvisioningException(String message, Throwable cause) {
            super(message, cause);
        }

        public KeycloakProvisioningException(String message) {
            super(message);
        }
    }

    public static class KeycloakConflictException extends KeycloakProvisioningException {
        public KeycloakConflictException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
