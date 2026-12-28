package io.tokido.identity.key;

import org.apiguardian.api.API;

import javax.crypto.SecretKey;
import java.time.Instant;
import java.util.Objects;

/**
 * A 256-bit AES key that protects the stateless login and session cookies.
 *
 * @param kid       key id; non-null, non-blank
 * @param key       AES key of 256 bits; non-null
 * @param createdAt creation instant; non-null
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public record EncryptionKey(String kid, SecretKey key, Instant createdAt) {
    public EncryptionKey {
        Objects.requireNonNull(kid, "kid");
        if (kid.isBlank()) {
            throw new IllegalArgumentException("kid must not be blank");
        }
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(createdAt, "createdAt");
        byte[] encoded = key.getEncoded();
        if (encoded != null && encoded.length != 32) {
            throw new IllegalArgumentException("encryption key must be 256 bits");
        }
    }

    /** Never prints key material. */
    @Override
    public String toString() {
        return "EncryptionKey[kid=" + kid + ", createdAt=" + createdAt + "]";
    }
}
