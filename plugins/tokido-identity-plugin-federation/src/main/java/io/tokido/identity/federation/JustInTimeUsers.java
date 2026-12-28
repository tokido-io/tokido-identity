package io.tokido.identity.federation;

import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.apiguardian.api.API;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;

/**
 * Creates a user on first login and updates the profile on later ones. The local subject is derived from the provider's
 * issuer and subject, so no link table is needed, and it can never collide with a user created otherwise. Such a user
 * has no password. Disabling the user locally keeps them out.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public final class JustInTimeUsers implements FederatedAccounts {

    private static final Set<String> COPIED = Set.of("name", "given_name", "family_name", "middle_name", "nickname",
            "preferred_username", "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale",
            "email", "email_verified");

    private final UserStore users;
    private final Consumer<User> save;

    /** @param save creates or replaces a user, e.g. {@code JdbcUserStore::save} */
    public JustInTimeUsers(UserStore users, Consumer<User> save) {
        this.users = Objects.requireNonNull(users, "users");
        this.save = Objects.requireNonNull(save, "save");
    }

    @Override
    public Optional<String> resolve(FederatedIdentity identity) {
        String subject = "fed-" + Values.sha256((identity.issuer() + "\n" + identity.subject())
                .getBytes(StandardCharsets.UTF_8));
        Map<String, Object> claims = new LinkedHashMap<>(identity.claims());
        claims.keySet().retainAll(COPIED);
        Optional<User> known = users.findBySubject(subject);
        User user = known.map(u -> new User(subject, u.username(), u.passwordHash(), u.enabled(), claims))
                .orElseGet(() -> new User(subject, subject, null, true, claims));
        if (known.filter(user::equals).isEmpty()) {
            save.accept(user);
        }
        return Optional.of(subject);
    }
}
