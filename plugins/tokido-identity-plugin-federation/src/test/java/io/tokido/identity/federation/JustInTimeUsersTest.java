package io.tokido.identity.federation;

import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class JustInTimeUsersTest {

    private static final Instant NOW = Instant.parse("2026-06-26T00:00:00Z");
    private final Map<String, User> users = new HashMap<>();
    private int saves;
    private final JustInTimeUsers accounts = new JustInTimeUsers(new UserStore() {
        @Override public Optional<User> findBySubject(String subject) {
            return Optional.ofNullable(users.get(subject));
        }

        @Override public Optional<User> findByUsername(String username) {
            return Optional.empty();
        }
    }, user -> {
        saves++;
        users.put(user.subject(), user);
    }, (subject, claims) -> {
        User u = users.get(subject);
        users.put(subject, new User(subject, u.username(), u.passwordHash(), u.enabled(), u.loginsValidFrom(), claims));
    });

    private String login(String issuer, String subject, Map<String, Object> claims) {
        return accounts.resolve(new FederatedIdentity("up", URI.create(issuer), subject, claims, NOW)).orElseThrow();
    }

    @Test
    void user_is_created_once_and_profile_changes_follow() {
        Map<String, Object> claims = Map.of("email", "a@example.com", "roles", "admin", "nonce", "n");
        String subject = login("https://a", "1", claims);
        assertThat(users.get(subject)).isEqualTo(
                new User(subject, subject, null, true, NOW.minusSeconds(60), Map.of("email", "a@example.com")));
        assertThat(login("https://a", "1", claims)).isEqualTo(subject);
        assertThat(saves).isEqualTo(1);
        login("https://a", "1", Map.of("email", "b@example.com"));
        assertThat(users.get(subject).claims()).containsEntry("email", "b@example.com");
    }

    @Test
    void same_email_or_subject_elsewhere_is_somebody_else() {
        Map<String, Object> claims = Map.of("email", "a@example.com", "email_verified", true);
        assertThat(login("https://a", "1", claims)).isNotEqualTo(login("https://b", "1", claims))
                .isNotEqualTo(login("https://a", "2", claims));
    }

    @Test
    void local_changes_are_kept() {
        String subject = login("https://a", "1", Map.of());
        users.put(subject, new User(subject, "renamed", null, false, Map.of()));
        login("https://a", "1", Map.of("name", "A"));
        assertThat(users.get(subject).enabled()).isFalse();
        assertThat(users.get(subject).username()).isEqualTo("renamed");
    }
}
