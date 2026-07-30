package com.payguard.user.service;

import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.JWKSet;
import java.util.*;
import org.springframework.stereotype.Service;

/** In-memory local key ring. Production must load encrypted keys from a secret manager. */
@Service
public class JwtKeyService {
    private final List<RSAKey> keys = new ArrayList<>();
    private String activeKid;
    public JwtKeyService() { keys.add(newKey()); keys.add(newKey()); activeKid = keys.get(0).getKeyID(); }
    public synchronized RSAKey active() { return keys.stream().filter(k -> k.getKeyID().equals(activeKid)).findFirst().orElseThrow(); }
    public synchronized void rotate() { keys.add(newKey()); activeKid = keys.get(keys.size() - 1).getKeyID(); while (keys.size() > 2) keys.remove(0); }
    public synchronized Map<String,Object> publicJwks() { return new JWKSet(new ArrayList<JWK>(keys.stream().map(RSAKey::toPublicJWK).toList())).toJSONObject(); }
    private RSAKey newKey() { try { return new RSAKeyGenerator(2048).keyID(UUID.randomUUID().toString()).generate(); } catch (Exception e) { throw new IllegalStateException(e); } }
}
