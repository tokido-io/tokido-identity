package io.tokido.identity.engine.userinfo;

import io.tokido.identity.claims.ClaimsRequest;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.user.User;

import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** Which user claims a scope releases: the standard scopes of OpenID Connect Core §5.4 plus custom ones. */
public final class ScopeClaims {

    private static final Map<String, Set<String>> STANDARD = Map.of(
            "profile", Set.of("name", "family_name", "given_name", "middle_name", "nickname", "preferred_username",
                    "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at"),
            "email", Set.of("email", "email_verified"),
            "address", Set.of("address"),
            "phone", Set.of("phone_number", "phone_number_verified"));

    private final Map<String, Set<String>> claimsByScope = new TreeMap<>(STANDARD);

    /** @param custom additional scopes and their claims; a standard scope given here is replaced */
    public ScopeClaims(Map<String, Set<String>> custom) {
        Objects.requireNonNull(custom, "custom").forEach((scope, claims) -> claimsByScope.put(scope, Set.copyOf(claims)));
    }

    /** The user's claims released by {@code scopes}, always with {@code sub} first. */
    Map<String, Object> select(User user, Collection<String> scopes) {
        Map<String, Object> released = new LinkedHashMap<>();
        released.put("sub", user.subject());
        for (String scope : new TreeSet<>(scopes)) {
            for (String claim : new TreeSet<>(claimsByScope.getOrDefault(scope, Set.of()))) {
                Object value = user.claims().get(claim);
                if (value != null) {
                    released.putIfAbsent(claim, value);
                }
            }
        }
        return released;
    }

    /** {@code requested} without the claims that no scope allowed for {@code client} would release. */
    public ClaimsRequest allowed(ClaimsRequest requested, RegisteredClient client) {
        Set<String> allowed = new HashSet<>();
        client.allowedScopes().forEach(scope -> allowed.addAll(claimsByScope.getOrDefault(scope, Set.of())));
        return new ClaimsRequest(intersect(requested.userInfo(), allowed), intersect(requested.idToken(), allowed));
    }

    /**
     * {@code scopes} plus those the {@code requested} claims belong to. The user consents to scopes, not to single
     * claims.
     */
    public Set<String> withScopesOf(ClaimsRequest requested, Set<String> scopes, RegisteredClient client) {
        Set<String> all = new TreeSet<>(scopes);
        Stream.concat(requested.userInfo().stream(), requested.idToken().stream()).sorted()
                .filter(claim -> all.stream().noneMatch(scope -> releases(scope, claim)))
                .forEach(claim -> client.allowedScopes().stream().sorted().filter(scope -> releases(scope, claim))
                        .findFirst().ifPresent(all::add));
        return all;
    }

    private boolean releases(String scope, String claim) {
        return claimsByScope.getOrDefault(scope, Set.of()).contains(claim);
    }

    /** The values the user has for {@code names}. */
    public static Map<String, Object> values(User user, Collection<String> names) {
        Map<String, Object> values = new LinkedHashMap<>();
        for (String name : new TreeSet<>(names)) {
            Object value = user.claims().get(name);
            if (value != null) {
                values.put(name, value);
            }
        }
        return values;
    }

    private static Set<String> intersect(Set<String> a, Set<String> b) {
        return a.stream().filter(b::contains).collect(Collectors.toSet());
    }

    public List<String> scopes() {
        return List.copyOf(claimsByScope.keySet());
    }

    public List<String> claims() {
        return claimsByScope.values().stream().flatMap(Set::stream).distinct().sorted().toList();
    }
}
