package io.tokido.identity.jdbc;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.sql.DataSource;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Keys of one use, shared by all instances and rotated by whichever notices first. Generations are numbered and
 * unique, so instances that start or rotate at the same moment agree on one key.
 */
final class KeyTable<K> {

    /** How often each instance looks for keys created by another. */
    static final Duration REFRESH = Duration.ofMinutes(1);
    private static final SecureRandom RANDOM = new SecureRandom();

    /** A decrypted row. */
    record Material(String kid, int generation, byte[] bytes, Instant createdAt) {
    }

    private record Snapshot<K>(K current, List<K> accepted, Instant loadedAt) {
    }

    private final Jdbc jdbc;
    private final String use;
    private final SecretKey masterKey;
    private final Clock clock;
    private final KeyRotation rotation;
    private final Supplier<byte[]> generator;
    private final Function<Material, K> factory;
    private volatile Snapshot<K> snapshot;

    KeyTable(DataSource dataSource, String use, SecretKey masterKey, Clock clock, KeyRotation rotation,
             Supplier<byte[]> generator, Function<Material, K> factory) {
        this.jdbc = new Jdbc(dataSource);
        this.use = use;
        this.masterKey = Objects.requireNonNull(masterKey, "masterKey");
        byte[] encoded = masterKey.getEncoded();
        if (encoded != null && encoded.length != 32) {
            throw new IllegalArgumentException("the master key must be 256 bits");
        }
        this.clock = Objects.requireNonNull(clock, "clock");
        this.rotation = Objects.requireNonNull(rotation, "rotation");
        this.generator = generator;
        this.factory = factory;
    }

    K current() {
        return snapshot().current();
    }

    List<K> accepted() {
        return snapshot().accepted();
    }

    private Snapshot<K> snapshot() {
        Snapshot<K> known = snapshot;
        if (isFresh(known)) {
            return known;
        }
        synchronized (this) {
            if (!isFresh(snapshot)) {
                snapshot = load();
            }
            return snapshot;
        }
    }

    private boolean isFresh(Snapshot<K> known) {
        return known != null && clock.instant().isBefore(known.loadedAt().plus(REFRESH));
    }

    private Snapshot<K> load() {
        Instant now = clock.instant();
        List<Material> rows = rows();
        if (rows.isEmpty() || !rows.getLast().createdAt().plus(rotation.rotateAfter()).isAfter(now)) {
            create(rows.isEmpty() ? 1 : rows.getLast().generation() + 1, now);
            rows = rows();
        }
        int current = 0;
        for (int i = 1; i < rows.size(); i++) {
            if (!usableFrom(rows.get(i)).isAfter(now)) {
                current = i;
            }
        }
        List<K> accepted = new ArrayList<>();
        K currentKey = null;
        for (int i = 0; i < rows.size(); i++) {
            if (i < current && !usableFrom(rows.get(i + 1)).plus(rotation.retain()).isAfter(now)) {
                jdbc.update("delete from tokido_key where kid = ?", rows.get(i).kid());
                continue;
            }
            K key = factory.apply(rows.get(i));
            accepted.add(key);
            if (i == current) {
                currentKey = key;
            }
        }
        return new Snapshot<>(currentKey, List.copyOf(accepted), now);
    }

    private Instant usableFrom(Material key) {
        return key.createdAt().plus(rotation.publishLead());
    }

    private List<Material> rows() {
        return jdbc.query("select * from tokido_key where key_use = ? order by generation", row -> {
            String kid = row.getString("kid");
            return new Material(kid, row.getInt("generation"), decrypt(kid, row.getString("material")),
                    Jdbc.instant(row, "created_at"));
        }, use);
    }

    private void create(int generation, Instant now) {
        byte[] id = new byte[8];
        RANDOM.nextBytes(id);
        String kid = HexFormat.of().formatHex(id);
        // If another instance was faster, its key is used instead.
        jdbc.insert("insert into tokido_key (kid, key_use, generation, material, created_at) values (?, ?, ?, ?, ?)",
                kid, use, generation, encrypt(kid, generator.get()), now);
    }

    private String encrypt(String kid, byte[] material) {
        byte[] iv = new byte[12];
        RANDOM.nextBytes(iv);
        try {
            byte[] sealed = cipher(Cipher.ENCRYPT_MODE, kid, iv).doFinal(material);
            Base64.Encoder base64 = Base64.getEncoder();
            return base64.encodeToString(iv) + "." + base64.encodeToString(sealed);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("could not encrypt a key", e);
        }
    }

    private byte[] decrypt(String kid, String value) {
        String[] parts = value.split("\\.", 2);
        try {
            Base64.Decoder base64 = Base64.getDecoder();
            return cipher(Cipher.DECRYPT_MODE, kid, base64.decode(parts[0])).doFinal(base64.decode(parts[1]));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("could not decrypt key " + kid + " from tokido_key; it was encrypted with "
                    + "another master key", e);
        }
    }

    /** The key id and use are authenticated, so rows cannot be swapped. */
    private Cipher cipher(int mode, String kid, byte[] iv) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, masterKey, new GCMParameterSpec(128, iv));
        cipher.updateAAD((use + ":" + kid).getBytes(StandardCharsets.UTF_8));
        return cipher;
    }
}
