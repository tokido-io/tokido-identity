package io.tokido.identity.user;

import org.apiguardian.api.API;

import java.time.Instant;
import java.util.Map;
import java.util.Objects;

/**
 * An end user as the protocol engine sees one.
 *
 * @param subject      stable, never reassigned identifier; becomes the {@code sub} claim; non-null, non-blank,
 *                     at most 255 ASCII characters (OpenID Connect Core §2)
 * @param username     login name; non-null, non-blank
 * @param passwordHash hash from the configured {@link PasswordHasher}, or null if the user has no password
 * @param enabled      a disabled user cannot log in and gets no new tokens
 * @param loginsValidFrom logins before this instant no longer count, e.g. since the password was reset; sessions,
 *                     refresh tokens and introspection of access tokens respect it; or null
 * @param claims       OpenID Connect standard and custom claims, e.g. {@code name}, {@code email}; non-null, immutable
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public record User(String subject, String username, String passwordHash, boolean enabled, Instant loginsValidFrom,
                   Map<String, Object> claims) {
    public User {
        Objects.requireNonNull(subject, "subject");
        if (subject.isBlank() || subject.length() > 255 || !subject.chars().allMatch(c -> c < 128)) {
            throw new IllegalArgumentException("subject must be 1 to 255 ASCII characters");
        }
        Objects.requireNonNull(username, "username");
        if (username.isBlank()) {
            throw new IllegalArgumentException("username must not be blank");
        }
        claims = claims == null ? Map.of() : Map.copyOf(claims);
    }

    /** A user all of whose logins count. */
    public User(String subject, String username, String passwordHash, boolean enabled, Map<String, Object> claims) {
        this(subject, username, passwordHash, enabled, null, claims);
    }

    /** This user with a new password, and with all logins before {@code now} ended. */
    public User withPassword(String passwordHash, Instant now) {
        return new User(subject, username, passwordHash, enabled, now, claims);
    }

    /**
     * This user disabled, and with all logins before {@code now} ended. Without the second part, sessions and refresh
     * tokens would work again once the user is enabled.
     */
    public User disabled(Instant now) {
        return new User(subject, username, passwordHash, false, now, claims);
    }

    /** Whether something derived from a login at {@code instant} may still be used. */
    public boolean acceptsLoginFrom(Instant instant) {
        return enabled && (loginsValidFrom == null
                || !instant.isBefore(loginsValidFrom));
    }

    /** Omits the password hash and the claims, which are personal data. */
    @Override
    public String toString() {
        return "User[subject=" + subject + ", enabled=" + enabled + "]";
    }
}
