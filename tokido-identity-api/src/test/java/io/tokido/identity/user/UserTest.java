package io.tokido.identity.user;

import io.tokido.identity.key.EncryptionKey;
import org.junit.jupiter.api.Test;

import javax.crypto.spec.SecretKeySpec;
import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class UserTest {

    @Test
    void does_not_print_personal_data_or_hash() {
        User user = new User("s1", "alice", "secret-hash", true, Map.of("email", "alice@example.com"));
        assertThat(user.toString()).contains("s1").doesNotContain("alice", "secret-hash");
    }

    @Test
    void subject_follows_openid_connect_limits() {
        assertThatIllegalArgumentException().isThrownBy(() -> new User("", "a", null, true, null));
        assertThatIllegalArgumentException().isThrownBy(() -> new User("x".repeat(256), "a", null, true, null));
        assertThatIllegalArgumentException().isThrownBy(() -> new User("jürgen", "a", null, true, null));
        assertThatIllegalArgumentException().isThrownBy(() -> new User("s", " ", null, true, null));
        assertThat(new User("s", "a", null, true, null).claims()).isEmpty();
    }

    @Test
    void encryption_key_is_256_bits_and_never_printed() {
        Instant now = Instant.parse("2026-06-26T00:00:00Z");
        EncryptionKey key = new EncryptionKey("k1", new SecretKeySpec(new byte[32], "AES"), now);
        assertThat(key.toString()).isEqualTo("EncryptionKey[kid=k1, createdAt=" + now + "]");
        assertThatIllegalArgumentException().isThrownBy(
                () -> new EncryptionKey("k1", new SecretKeySpec(new byte[16], "AES"), now));
        assertThatIllegalArgumentException().isThrownBy(
                () -> new EncryptionKey(" ", new SecretKeySpec(new byte[32], "AES"), now));
    }
}
