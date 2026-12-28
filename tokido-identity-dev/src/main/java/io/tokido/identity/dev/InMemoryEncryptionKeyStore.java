package io.tokido.identity.dev;

import io.tokido.identity.key.EncryptionKey;
import io.tokido.identity.key.EncryptionKeyStore;
import org.apiguardian.api.API;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import javax.crypto.spec.SecretKeySpec;

/**
 * DEV-ONLY {@link EncryptionKeyStore} with a random key per process: restarting logs everyone out, and instances do
 * not understand each other's cookies.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public final class InMemoryEncryptionKeyStore implements EncryptionKeyStore {

    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    private volatile List<EncryptionKey> keys;

    public InMemoryEncryptionKeyStore(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
        this.keys = List.of(generate());
    }

    /** Use a new key from now on; keep accepting the old ones. */
    public synchronized void rotate() {
        List<EncryptionKey> next = new ArrayList<>();
        next.add(generate());
        next.addAll(keys);
        keys = List.copyOf(next);
    }

    @Override
    public EncryptionKey currentEncryptionKey() {
        return keys.get(0);
    }

    @Override
    public List<EncryptionKey> decryptionKeys() {
        return keys;
    }

    private EncryptionKey generate() {
        byte[] key = new byte[32];
        byte[] kid = new byte[8];
        random.nextBytes(key);
        random.nextBytes(kid);
        return new EncryptionKey(HexFormat.of().formatHex(kid), new SecretKeySpec(key, "AES"), clock.instant());
    }
}
