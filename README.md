# PayGuard User Service

Runs on `http://localhost:8086`. It issues HS256 JWTs for local development with `iss`, `sub`, `merchant_id`, `merchant_tier`, `roles`, `scope`, `iat`, and `exp` claims. Consumers must validate the signature using `JWT_SECRET`, expiry, and issuer `PAYGUARD_JWT_ISSUER`; production key rotation/JWKS remains required before deployment.
