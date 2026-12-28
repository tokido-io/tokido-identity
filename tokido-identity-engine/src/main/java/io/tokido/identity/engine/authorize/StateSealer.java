package io.tokido.identity.engine.authorize;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.DirectDecrypter;
import com.nimbusds.jose.crypto.DirectEncrypter;
import io.tokido.identity.engine.Json;
import io.tokido.identity.key.EncryptionKey;
import io.tokido.identity.key.EncryptionKeyStore;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Seals small state into an authenticated-encrypted string (JWE, {@code dir} + {@code A256GCM}) that the browser
 * holds as a cookie. The {@code typ} header is authenticated and binds a value to its purpose, so a session cannot
 * be replayed as a login interaction or the reverse.
 */
final class StateSealer {

    private final EncryptionKeyStore keys;

    StateSealer(EncryptionKeyStore keys) {
        this.keys = Objects.requireNonNull(keys, "keys");
    }

    String seal(String purpose, Map<String, Object> state) {
        EncryptionKey key = keys.currentEncryptionKey();
        JWEHeader header = new JWEHeader.Builder(JWEAlgorithm.DIR, EncryptionMethod.A256GCM)
                .keyID(key.kid()).type(new JOSEObjectType(purpose)).build();
        JWEObject jwe = new JWEObject(header, new Payload(Json.write(state)));
        try {
            jwe.encrypt(new DirectEncrypter(key.key()));
        } catch (com.nimbusds.jose.JOSEException e) {
            throw new IllegalStateException("could not encrypt browser state", e);
        }
        return jwe.serialize();
    }

    /** Empty if the value is missing, tampered with, for another purpose, or sealed with an unknown key. */
    Optional<Map<String, Object>> open(String purpose, String sealed) {
        if (sealed == null || sealed.isBlank()) {
            return Optional.empty();
        }
        try {
            JWEObject jwe = JWEObject.parse(sealed);
            JWEHeader header = jwe.getHeader();
            if (!JWEAlgorithm.DIR.equals(header.getAlgorithm())
                    || !EncryptionMethod.A256GCM.equals(header.getEncryptionMethod())
                    || header.getCompressionAlgorithm() != null
                    || header.getType() == null || !purpose.equals(header.getType().getType())) {
                return Optional.empty();
            }
            for (EncryptionKey key : keys.decryptionKeys()) {
                if (key.kid().equals(header.getKeyID())) {
                    jwe.decrypt(new DirectDecrypter(key.key()));
                    return Optional.of(Json.parse(jwe.getPayload().toString()));
                }
            }
            return Optional.empty();
        } catch (Exception e) {
            return Optional.empty();
        }
    }
}
