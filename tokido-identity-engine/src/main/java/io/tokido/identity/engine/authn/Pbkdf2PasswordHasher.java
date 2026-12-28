package io.tokido.identity.engine.authn;

import io.tokido.identity.engine.client.Pbkdf2SecretHasher;
import io.tokido.identity.user.PasswordHasher;
import org.apiguardian.api.API;

/**
 * Default {@link PasswordHasher}: PBKDF2-HMAC-SHA256 with 600,000 iterations, the OWASP recommendation for this
 * algorithm. JDK-only; supply an Argon2id or bcrypt implementation if you can add a dependency.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public final class Pbkdf2PasswordHasher implements PasswordHasher {

    private final Pbkdf2SecretHasher delegate;

    public Pbkdf2PasswordHasher() {
        this(600_000);
    }

    public Pbkdf2PasswordHasher(int iterations) {
        this.delegate = new Pbkdf2SecretHasher(iterations);
    }

    @Override
    public String hash(String password) {
        return delegate.hash(password);
    }

    @Override
    public boolean matches(String password, String storedHash) {
        return delegate.matches(password, storedHash);
    }
}
