package io.tokido.identity.federation;

import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.apiguardian.api.API;

import java.nio.charset.StandardCharsets;
import java.time.InstantSource;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiConsumer;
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
    private final Consumer<User> create;
    private final BiConsumer<String, Map<String, Object>> updateClaims;
    private final InstantSource clock;

    /**
     * @param create       creates a user, e.g. {@code JdbcUserStore::save}
     * @param updateClaims replaces the claims of a user and nothing else, e.g. {@code JdbcUserStore::updateClaims}
     */
    public JustInTimeUsers(UserStore users, Consumer<User> create,
                           BiConsumer<String, Map<String, Object>> updateClaims) {
        this(users, create, updateClaims, InstantSource.system());
    }

    JustInTimeUsers(UserStore users, Consumer<User> create, BiConsumer<String, Map<String, Object>> updateClaims,
                    InstantSource clock) {
        this.users = Objects.requireNonNull(users, "users");
        this.create = Objects.requireNonNull(create, "create");
        this.updateClaims = Objects.requireNonNull(updateClaims, "updateClaims");
        this.clock = clock;
    }

    @Override
    public Optional<String> resolve(FederatedIdentity identity) {
        String subject = "fed-" + Values.sha256((identity.issuer() + "\n" + identity.subject())
                .getBytes(StandardCharsets.UTF_8));
        Map<String, Object> claims = new LinkedHashMap<>(identity.claims());
        claims.keySet().retainAll(COPIED);
        Optional<User> known = users.findBySubject(subject);
        if (known.isEmpty()) {
            // If the user existed before and was deleted, logins of that time must not come back to life.
            create.accept(new User(subject, subject, null, true, clock.instant(), claims));
        } else if (!known.get().claims().equals(claims)) {
            updateClaims.accept(subject, claims);
        }
        return Optional.of(subject);
    }
}
