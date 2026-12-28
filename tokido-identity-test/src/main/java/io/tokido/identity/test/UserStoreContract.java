package io.tokido.identity.test;

import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.apiguardian.api.API;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Contract any {@link UserStore} must satisfy. */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public abstract class UserStoreContract {

    private static final User ALICE = new User("sub-1", "alice", "hash", true, Instant.parse("2026-01-02T03:04:05.678Z"),
            Map.of("name", "Alice", "email", "alice@example.com", "email_verified", true,
                    "address", Map.of("locality", "Bern")));
    private static final User BOB = new User("sub-2", "bob", null, false, Map.of());

    protected abstract UserStore storeWith(User... users);

    @Test
    protected void finds_by_subject_and_username_with_every_field() {
        UserStore store = storeWith(ALICE, BOB);
        assertThat(store.findBySubject("sub-1")).contains(ALICE);
        assertThat(store.findByUsername("alice")).contains(ALICE);
    }

    @Test
    protected void returns_disabled_users_and_users_without_password() {
        assertThat(storeWith(ALICE, BOB).findByUsername("bob")).contains(BOB);
    }

    @Test
    protected void unknown_users_are_empty() {
        UserStore store = storeWith(ALICE);
        assertThat(store.findBySubject("alice")).isEmpty();
        assertThat(store.findByUsername("sub-1")).isEmpty();
    }
}
