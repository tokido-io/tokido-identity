package io.tokido.identity.example;

import io.tokido.identity.dev.InMemoryUserStore;
import io.tokido.identity.user.PasswordHasher;
import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

import java.util.Map;

/** Registers a demo user. DEV ONLY: the password is a well-known literal. */
@Configuration
@Profile("!postgres")
public class ExampleUserConfig {

    static final String ALICE = "alice-0001";

    @Bean
    public UserStore userStore(PasswordHasher hasher) {
        InMemoryUserStore store = new InMemoryUserStore(hasher);
        store.save(alice(hasher));
        return store;
    }

    static User alice(PasswordHasher hasher) {
        return new User(ALICE, "alice", hasher.hash("password"), true, Map.of(
                "name", "Alice Example",
                "given_name", "Alice",
                "family_name", "Example",
                "preferred_username", "alice",
                "email", "alice@example.com",
                "email_verified", true));
    }
}
