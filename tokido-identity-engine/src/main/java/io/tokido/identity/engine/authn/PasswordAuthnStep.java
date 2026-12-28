package io.tokido.identity.engine.authn;

import io.tokido.identity.authn.AuthnContext;
import io.tokido.identity.authn.AuthnResult;
import io.tokido.identity.authn.AuthnStep;
import io.tokido.identity.authn.Authentication;
import io.tokido.identity.user.PasswordHasher;
import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.apiguardian.api.API;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Built-in username and password step. Prompts with the {@code login} view, which submits {@code username} and
 * {@code password}. Unknown user, wrong password, missing password and disabled user are indistinguishable to
 * the caller, in both message and timing.
 *
 * <p>It does not limit attempts; put a rate limit in front of {@code POST /login}.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public final class PasswordAuthnStep implements AuthnStep {

    public static final String ID = "password";
    public static final String VIEW = "login";
    /** Longer input is rejected before hashing. */
    private static final int MAX_PASSWORD_LENGTH = 1024;

    private final UserStore users;
    private final PasswordHasher hasher;
    private final String dummyHash;

    private final String acr;

    public PasswordAuthnStep(UserStore users, PasswordHasher hasher) {
        this(users, hasher, null);
    }

    /** @param acr authentication context class that a password login has in your policy, or null to claim none */
    public PasswordAuthnStep(UserStore users, PasswordHasher hasher, String acr) {
        this.acr = acr;
        this.users = Objects.requireNonNull(users, "users");
        this.hasher = Objects.requireNonNull(hasher, "hasher");
        this.dummyHash = hasher.hash("tokido-enumeration-guard");
    }

    @Override
    public String id() {
        return ID;
    }

    @Override
    public Set<String> acrValues() {
        return acr == null ? Set.of() : Set.of(acr);
    }

    @Override
    public AuthnResult authenticate(AuthnContext context) {
        if (context.authentication() != null) {
            return new AuthnResult.Skip();
        }
        String username = context.input().get("username");
        String password = context.input().get("password");
        if (username == null && password == null) {
            String hint = context.request().loginHint();
            return new AuthnResult.Prompt(VIEW, hint == null ? Map.of() : Map.of("username", hint), null, Map.of());
        }
        if (username == null || username.isBlank() || password == null || password.isEmpty()
                || password.length() > MAX_PASSWORD_LENGTH) {
            return invalid(username);
        }
        Optional<User> user = users.findByUsername(username);
        String hash = user.map(User::passwordHash).orElse(null);
        boolean matches = hasher.matches(password, hash == null ? dummyHash : hash);
        if (!matches || hash == null || !user.get().enabled()) {
            return invalid(username);
        }
        // Checking takes long enough for a password reset to overtake it.
        if (users.findBySubject(user.get().subject()).filter(u -> hash.equals(u.passwordHash())
                && Objects.equals(u.loginsValidFrom(), user.get().loginsValidFrom())).isEmpty()) {
            return invalid(username);
        }
        return new AuthnResult.Success(new Authentication(user.get().subject(), context.now(), acr, Set.of("pwd")));
    }

    private static AuthnResult invalid(String username) {
        return new AuthnResult.Prompt(VIEW, username == null ? Map.of() : Map.of("username", username),
                "invalid_credentials", Map.of());
    }
}
