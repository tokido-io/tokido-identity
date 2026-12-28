package io.tokido.identity.engine.grant;

import io.tokido.identity.authn.Authentication;
import io.tokido.identity.claims.ClaimsRequest;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.engine.Events;
import io.tokido.identity.engine.management.ActiveTokens;
import io.tokido.identity.engine.userinfo.ScopeClaims;
import io.tokido.identity.engine.userinfo.UserInfoEndpoint;
import io.tokido.identity.engine.util.Hashes;
import io.tokido.identity.event.IdentityEvent;
import io.tokido.identity.grant.AccessTokenRequest;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.grant.IdTokenRequest;
import io.tokido.identity.grant.MintedToken;
import io.tokido.identity.grant.RefreshToken;
import io.tokido.identity.grant.TokenMinter;
import io.tokido.identity.grant.TokenResponse;
import io.tokido.identity.user.User;
import org.apiguardian.api.API;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/** Issues the tokens of a user authorization: access token, ID token for {@code openid}, and refresh token. */
@API(status = API.Status.INTERNAL, since = "0.9.0")
public final class UserTokens {

    private final GrantStore grants;
    private final Supplier<String> secretSource;
    private final Duration refreshTokenTtl;
    private final ScopeClaims scopeClaims;

    private final Events events;

    /** @param refreshTokenTtl how long after the login refresh tokens work, counted from the first one */
    public UserTokens(GrantStore grants, Supplier<String> secretSource, Duration refreshTokenTtl, ScopeClaims scopeClaims,
                      Events events) {
        this.scopeClaims = Objects.requireNonNull(scopeClaims, "scopeClaims");
        this.events = Objects.requireNonNull(events, "events");
        this.grants = Objects.requireNonNull(grants, "grants");
        this.secretSource = Objects.requireNonNull(secretSource, "secretSource");
        this.refreshTokenTtl = Objects.requireNonNull(refreshTokenTtl, "refreshTokenTtl");
        if (refreshTokenTtl.isNegative() || refreshTokenTtl.isZero()) {
            throw new IllegalArgumentException("refreshTokenTtl must be positive");
        }
    }

    Instant refreshExpiry(Instant now) {
        return now.plus(refreshTokenTtl);
    }

    /** A single-use credential came back: end the login it belongs to. */
    void reused(String grantId, String clientId, String subject, String grantType, Instant now) {
        grants.revokeGrant(grantId, now);
        events.publish(new IdentityEvent.ReuseDetected(now, clientId, subject, grantId, grantType));
    }

    /**
     * @param scopes        scopes of the access and ID token
     * @param nonce         for the ID token, or null
     * @param refreshScopes scopes the refresh token keeps, or null to issue none
     * @param requested     user claims requested one by one; used with the {@code openid} scope
     * @param grantedAt     when the user logged in or confirmed access
     */
    TokenResponse issue(TokenMinter minter, String grantType, RegisteredClient client, String grantId,
                        Authentication authentication, Set<String> scopes, String nonce, Set<String> refreshScopes,
                        ClaimsRequest requested, User user, Instant grantedAt, Instant refreshExpiry) {
        ClaimsRequest claims = !scopes.contains("openid") ? ClaimsRequest.NONE : scopeClaims.allowed(requested, client);
        if (refreshScopes != null) {
            // A refresh may ask for fewer scopes; their claims go too. The next refresh can have them again.
            claims = scopeClaims.narrowed(claims, refreshScopes, scopes);
        }
        Map<String, Object> extra = new HashMap<>(Map.of(ActiveTokens.LOGIN_AT, grantedAt.toEpochMilli()));
        if (!claims.userInfo().isEmpty()) {
            extra.put(UserInfoEndpoint.REQUESTED_CLAIMS, claims.userInfo().stream().sorted().toList());
        }
        MintedToken accessToken = minter.mintAccessToken(new AccessTokenRequest(grantType, client,
                authentication.subject(), scopes, Set.of(), extra, grantId));
        String idToken = !scopes.contains("openid") ? null : minter.mintIdToken(new IdTokenRequest(grantType, client,
                authentication, scopes, nonce, accessToken.value(),
                ScopeClaims.values(user, claims.idToken()))).value();
        String refreshToken = null;
        if (refreshScopes != null) {
            refreshToken = secretSource.get();
            grants.saveRefreshToken(new RefreshToken(Hashes.sha256(refreshToken), grantId, client.clientId(),
                    refreshScopes, authentication, grantedAt, refreshExpiry, requested));
        }
        return new TokenResponse(accessToken.value(), "Bearer",
                Duration.between(accessToken.issuedAt(), accessToken.expiresAt()), scopes, idToken, refreshToken);
    }
}
