package io.tokido.identity.jdbc;

import io.tokido.identity.key.EncryptionKey;
import io.tokido.identity.key.EncryptionKeyStore;
import org.apiguardian.api.API;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.sql.DataSource;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.List;

/** {@link EncryptionKeyStore} that works like {@link JdbcKeyStore}. */
@API(status = API.Status.EXPERIMENTAL, since = "0.8.0")
public final class JdbcEncryptionKeyStore implements EncryptionKeyStore {

    private final KeyTable<EncryptionKey> keys;

    public JdbcEncryptionKeyStore(DataSource dataSource, SecretKey masterKey, Clock clock) {
        this(dataSource, masterKey, clock, KeyRotation.DEFAULT);
    }

    /** @param masterKey 256-bit AES key */
    public JdbcEncryptionKeyStore(DataSource dataSource, SecretKey masterKey, Clock clock, KeyRotation rotation) {
        SecureRandom random = new SecureRandom();
        this.keys = new KeyTable<>(dataSource, "enc", masterKey, clock, rotation, () -> {
            byte[] key = new byte[32];
            random.nextBytes(key);
            return key;
        }, m -> new EncryptionKey(m.kid(), new SecretKeySpec(m.bytes(), "AES"), m.createdAt()));
    }

    @Override
    public EncryptionKey currentEncryptionKey() {
        return keys.current();
    }

    @Override
    public List<EncryptionKey> decryptionKeys() {
        return keys.accepted();
    }
}
