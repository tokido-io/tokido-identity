package io.tokido.identity.dev;

import io.tokido.identity.user.PasswordHasher;
import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.apiguardian.api.API;

import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** DEV-ONLY in-memory {@link UserStore}. User names are case-insensitive. */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public final class InMemoryUserStore implements UserStore {

    private final PasswordHasher hasher;
    private final Map<String, User> bySubject = new ConcurrentHashMap<>();

    public InMemoryUserStore(PasswordHasher hasher) {
        this.hasher = Objects.requireNonNull(hasher, "hasher");
    }

    /** Add or replace a user, hashing the password. */
    public void register(String subject, String username, String password, Map<String, Object> claims) {
        save(new User(subject, username, hasher.hash(password), true, claims));
    }

    /** Add or replace a user. */
    public void save(User user) {
        findByUsername(user.username()).filter(other -> !other.subject().equals(user.subject())).ifPresent(other -> {
            throw new IllegalArgumentException("username is taken");
        });
        bySubject.put(user.subject(), user);
    }

    /** Replace only the claims of an existing user. */
    public void updateClaims(String subject, Map<String, Object> claims) {
        bySubject.computeIfPresent(subject, (s, u) ->
                new User(s, u.username(), u.passwordHash(), u.enabled(), u.loginsValidFrom(), claims));
    }

    @Override
    public Optional<User> findBySubject(String subject) {
        return Optional.ofNullable(bySubject.get(Objects.requireNonNull(subject, "subject")));
    }

    @Override
    public Optional<User> findByUsername(String username) {
        String wanted = username.toLowerCase(Locale.ROOT);
        return bySubject.values().stream()
                .filter(u -> u.username().toLowerCase(Locale.ROOT).equals(wanted)).findFirst();
    }
}
