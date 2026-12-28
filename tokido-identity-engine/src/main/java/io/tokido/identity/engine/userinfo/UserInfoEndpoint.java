package io.tokido.identity.engine.userinfo;

import com.nimbusds.jwt.JWTClaimsSet;
import io.tokido.identity.engine.signing.OwnTokens;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.grant.OAuthError;
import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;

import java.net.URI;
import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/** The UserInfo endpoint (OpenID Connect Core §5.3). */
public final class UserInfoEndpoint {

    private static final UserInfoResult.Error INVALID = new UserInfoResult.Error(OAuthError.INVALID_TOKEN,
            "the access token is invalid, expired or revoked");

    private final URI issuer;
    private final OwnTokens tokens;
    private final GrantStore grants;
    private final UserStore users;
    private final ScopeClaims scopeClaims;
    private final Clock clock;

    public UserInfoEndpoint(URI issuer, OwnTokens tokens, GrantStore grants, UserStore users, ScopeClaims scopeClaims,
                            Clock clock) {
        this.issuer = Objects.requireNonNull(issuer, "issuer");
        this.tokens = Objects.requireNonNull(tokens, "tokens");
        this.grants = Objects.requireNonNull(grants, "grants");
        this.users = Objects.requireNonNull(users, "users");
        this.scopeClaims = Objects.requireNonNull(scopeClaims, "scopeClaims");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public UserInfoResult handle(String accessToken) {
        JWTClaimsSet token = tokens.verifyAccessToken(accessToken, clock.instant()).orElse(null);
        if (token == null || !token.getAudience().contains(issuer.toString())) {
            return INVALID;
        }
        Set<String> scopes = Set.of(((String) token.getClaim("scope")).split(" "));
        if (!scopes.contains("openid")) {
            return new UserInfoResult.Error(OAuthError.INSUFFICIENT_SCOPE, "the openid scope is required");
        }
        // Tokens without a grant were not issued to a user.
        if (!(token.getClaim("grant_id") instanceof String grantId) || grants.isGrantRevoked(grantId)) {
            return INVALID;
        }
        Optional<User> user = users.findBySubject(token.getSubject()).filter(User::enabled);
        return user.<UserInfoResult>map(u -> new UserInfoResult.Success(scopeClaims.select(u, scopes))).orElse(INVALID);
    }
}
