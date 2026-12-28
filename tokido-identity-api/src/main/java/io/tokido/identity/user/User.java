package io.tokido.identity.user;

import org.apiguardian.api.API;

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
 * @param claims       OpenID Connect standard and custom claims, e.g. {@code name}, {@code email}; non-null, immutable
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public record User(String subject, String username, String passwordHash, boolean enabled, Map<String, Object> claims) {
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

    /** Omits the password hash and the claims, which are personal data. */
    @Override
    public String toString() {
        return "User[subject=" + subject + ", enabled=" + enabled + "]";
    }
}
