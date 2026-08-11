package com.payguard.user.security;

/**
 * Wraps and unwraps signing-key material with a key that never leaves the key manager.
 *
 * <p>Kept as an interface so the AES-GCM local implementation used for development and tests can
 * be swapped for AWS KMS in production without touching the key-ring service.
 */
public interface KeyWrapper {

    /** Identifier of the wrapping key, persisted alongside the ciphertext for rotation. */
    String wrapKeyId();

    String wrap(String plaintext);

    String unwrap(String ciphertext);
}
