package io.tokido.identity.engine.userinfo;

import com.nimbusds.jwt.JWTClaimsSet;
import io.tokido.identity.engine.management.ActiveTokens;
import io.tokido.identity.grant.OAuthError;
import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.apiguardian.api.API;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/** The UserInfo endpoint (OpenID Connect Core §5.3). */
@API(status = API.Status.INTERNAL, since = "0.9.0")
public final class UserInfoEndpoint {

    /** Access token claim that lists the user claims requested one by one. */
    public static final String REQUESTED_CLAIMS = "userinfo_claims";

    private static final UserInfoResult.Error INVALID = new UserInfoResult.Error(OAuthError.INVALID_TOKEN,
            "the access token is invalid, expired or revoked");

    private final URI issuer;
    private final ActiveTokens tokens;
    private final UserStore users;
    private final ScopeClaims scopeClaims;

    public UserInfoEndpoint(URI issuer, ActiveTokens tokens, UserStore users, ScopeClaims scopeClaims) {
        this.issuer = Objects.requireNonNull(issuer, "issuer");
        this.tokens = Objects.requireNonNull(tokens, "tokens");
        this.users = Objects.requireNonNull(users, "users");
        this.scopeClaims = Objects.requireNonNull(scopeClaims, "scopeClaims");
    }

    public UserInfoResult handle(String accessToken) {
        JWTClaimsSet token = tokens.find(accessToken).orElse(null);
        if (token == null || !token.getAudience().contains(issuer.toString())) {
            return INVALID;
        }
        Set<String> scopes = Set.of(((String) token.getClaim("scope")).split(" "));
        if (!scopes.contains("openid")) {
            return new UserInfoResult.Error(OAuthError.INSUFFICIENT_SCOPE, "the openid scope is required");
        }
        // Tokens without a grant were not issued to a user.
        if (!(token.getClaim("grant_id") instanceof String)) {
            return INVALID;
        }
        Optional<User> user = users.findBySubject(token.getSubject()).filter(User::enabled);
        return user.<UserInfoResult>map(u -> {
            Map<String, Object> claims = scopeClaims.select(u, scopes);
            if (token.getClaim(REQUESTED_CLAIMS) instanceof List<?> names) {
                ScopeClaims.values(u, names.stream().map(String::valueOf).toList()).forEach(claims::putIfAbsent);
            }
            return new UserInfoResult.Success(claims);
        }).orElse(INVALID);
    }
}
