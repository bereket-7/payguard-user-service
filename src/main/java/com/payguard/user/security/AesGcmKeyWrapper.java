package com.payguard.user.security;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * Envelope-encrypts signing keys with an AES-256-GCM master key supplied by the environment.
 *
 * <p>This is the default implementation so a database dump alone never yields usable signing keys.
 * In production the master key comes from a secret manager; swap in a KMS-backed
 * {@link KeyWrapper} to keep the master key off the pod entirely.
 */
@Component
public class AesGcmKeyWrapper implements KeyWrapper {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_LENGTH = 12;
    private static final int TAG_LENGTH_BITS = 128;

    private final SecretKeySpec masterKey;
    private final String wrapKeyId;
    private final SecureRandom random = new SecureRandom();

    public AesGcmKeyWrapper(
            @Value("${payguard.jwt.key-encryption-key:}") String base64MasterKey,
            @Value("${payguard.jwt.key-encryption-key-id:local-dev}") String wrapKeyId) {
        if (!StringUtils.hasText(base64MasterKey)) {
            throw new IllegalStateException(
                    "payguard.jwt.key-encryption-key is required — signing keys must not be stored unwrapped");
        }
        byte[] keyBytes = Base64.getDecoder().decode(base64MasterKey);
        if (keyBytes.length != 32) {
            throw new IllegalStateException(
                    "payguard.jwt.key-encryption-key must be a base64-encoded 256-bit key");
        }
        this.masterKey = new SecretKeySpec(keyBytes, "AES");
        this.wrapKeyId = wrapKeyId;
    }

    @Override
    public String wrapKeyId() {
        return wrapKeyId;
    }

    @Override
    public String wrap(String plaintext) {
        try {
            byte[] iv = new byte[IV_LENGTH];
            random.nextBytes(iv);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, masterKey, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            byte[] combined = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(ciphertext, 0, combined, iv.length, ciphertext.length);
            return Base64.getEncoder().encodeToString(combined);
        } catch (Exception ex) {
            throw new IllegalStateException("failed to wrap signing key", ex);
        }
    }

    @Override
    public String unwrap(String ciphertext) {
        try {
            byte[] combined = Base64.getDecoder().decode(ciphertext);
            if (combined.length <= IV_LENGTH) {
                throw new IllegalStateException("wrapped key is truncated");
            }
            byte[] iv = new byte[IV_LENGTH];
            System.arraycopy(combined, 0, iv, 0, IV_LENGTH);
            byte[] payload = new byte[combined.length - IV_LENGTH];
            System.arraycopy(combined, IV_LENGTH, payload, 0, payload.length);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, masterKey, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            return new String(cipher.doFinal(payload), StandardCharsets.UTF_8);
        } catch (Exception ex) {
            throw new IllegalStateException("failed to unwrap signing key", ex);
        }
    }
}
