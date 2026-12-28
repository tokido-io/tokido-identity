package io.tokido.identity.user;

import org.apiguardian.api.API;

import java.util.Optional;

/**
 * Storage SPI for end users. Return disabled users too; the engine checks {@link User#acceptsLoginFrom}.
 * Implementations must be safe for concurrent reads.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public interface UserStore {

    /**
     * @param subject the {@code sub} value; non-null
     * @return the user, or empty if unknown
     */
    Optional<User> findBySubject(String subject);

    /**
     * @param username the login name as typed; the store decides on case and normalization; non-null
     * @return the user, or empty if unknown
     */
    Optional<User> findByUsername(String username);
}
