package io.tokido.identity.example;

import io.tokido.identity.dev.InMemoryUserStore;
import io.tokido.identity.user.PasswordHasher;
import io.tokido.identity.user.UserStore;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.Map;

/** Registers a demo user. DEV ONLY: the password is a well-known literal. */
@Configuration
public class ExampleUserConfig {

    @Bean
    public UserStore userStore(PasswordHasher hasher) {
        InMemoryUserStore store = new InMemoryUserStore(hasher);
        store.register("alice-0001", "alice", "password", Map.of(
                "name", "Alice Example",
                "given_name", "Alice",
                "family_name", "Example",
                "preferred_username", "alice",
                "email", "alice@example.com",
                "email_verified", true));
        return store;
    }
}
