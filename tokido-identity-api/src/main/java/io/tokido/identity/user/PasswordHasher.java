package io.tokido.identity.user;

import org.apiguardian.api.API;

/**
 * Hashes and verifies user passwords. Separate from
 * {@link io.tokido.identity.client.SecretHasher}: passwords are guessable, so they need a much higher cost
 * than random client secrets. Implementations must compare in constant time and never expose the plaintext.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public interface PasswordHasher {

    /**
     * @param password the plaintext password; non-null
     * @return an opaque, self-describing hash
     */
    String hash(String password);

    /**
     * @param password   the presented password; non-null
     * @param storedHash a value from {@link #hash(String)}
     * @return true iff the password matches; false on mismatch or a malformed hash
     */
    boolean matches(String password, String storedHash);
}
