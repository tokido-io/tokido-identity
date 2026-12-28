package io.tokido.identity.dev;

import io.tokido.identity.test.UserStoreContract;
import io.tokido.identity.user.PasswordHasher;
import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class InMemoryUserStoreTest extends UserStoreContract {

    private static final PasswordHasher HASHER = new PasswordHasher() {
        @Override public String hash(String password) {
            return "h:" + password;
        }

        @Override public boolean matches(String password, String storedHash) {
            return hash(password).equals(storedHash);
        }
    };

    @Override
    protected UserStore storeWith(User... users) {
        InMemoryUserStore store = new InMemoryUserStore(HASHER);
        for (User user : users) {
            store.save(user);
        }
        return store;
    }

    @Test
    void register_hashes_the_password_and_usernames_ignore_case() {
        InMemoryUserStore store = new InMemoryUserStore(HASHER);
        store.register("s", "Alice", "pw", Map.of());
        assertThat(store.findByUsername("aLICE").orElseThrow().passwordHash()).isEqualTo("h:pw");
    }

    @Test
    void a_username_belongs_to_one_user() {
        InMemoryUserStore store = new InMemoryUserStore(HASHER);
        store.register("s1", "alice", "pw", Map.of());
        assertThatIllegalArgumentException().isThrownBy(() -> store.register("s2", "ALICE", "pw", Map.of()));
    }
}
