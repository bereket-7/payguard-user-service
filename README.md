# PayGuard User Service

Runs on `http://localhost:8086`. Keycloak is the JWT issuer (see ADR-005). This service owns merchants, invites, roles, and notification preferences, and it provisions Keycloak users so tokens carry `sub`, `merchant_id`, `merchant_tier`, `roles`, and `scope`.

Consumers validate tokens with the Keycloak JWKS (`PAYGUARD_JWKS_URI`) and issuer (`PAYGUARD_JWT_ISSUER`, default `http://localhost:8180/realms/payguard`). This service does not sign access tokens and does not use a shared HS256 secret.
