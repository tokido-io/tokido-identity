package io.tokido.identity.engine.grant;

import io.tokido.identity.authn.Authentication;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.engine.util.Hashes;
import io.tokido.identity.grant.AccessTokenRequest;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.grant.IdTokenRequest;
import io.tokido.identity.grant.MintedToken;
import io.tokido.identity.grant.RefreshToken;
import io.tokido.identity.grant.TokenMinter;
import io.tokido.identity.grant.TokenResponse;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/** Issues the tokens of a user authorization: access token, ID token for {@code openid}, and refresh token. */
public final class UserTokens {

    private final GrantStore grants;
    private final Supplier<String> secretSource;
    private final Duration refreshTokenTtl;

    /** @param refreshTokenTtl how long after the login refresh tokens work, counted from the first one */
    public UserTokens(GrantStore grants, Supplier<String> secretSource, Duration refreshTokenTtl) {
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

    /**
     * @param scopes        scopes of the access and ID token
     * @param nonce         for the ID token, or null
     * @param refreshScopes scopes the refresh token keeps, or null to issue none
     */
    TokenResponse issue(TokenMinter minter, String grantType, RegisteredClient client, String grantId,
                        Authentication authentication, Set<String> scopes, String nonce, Set<String> refreshScopes,
                        Instant now, Instant refreshExpiry) {
        MintedToken accessToken = minter.mintAccessToken(new AccessTokenRequest(grantType, client,
                authentication.subject(), scopes, Set.of(), Map.of(), grantId));
        String idToken = !scopes.contains("openid") ? null : minter.mintIdToken(new IdTokenRequest(grantType, client,
                authentication, scopes, nonce, accessToken.value())).value();
        String refreshToken = null;
        if (refreshScopes != null) {
            refreshToken = secretSource.get();
            grants.saveRefreshToken(new RefreshToken(Hashes.sha256(refreshToken), grantId, client.clientId(),
                    refreshScopes, authentication, now, refreshExpiry));
        }
        return new TokenResponse(accessToken.value(), "Bearer",
                Duration.between(accessToken.issuedAt(), accessToken.expiresAt()), scopes, idToken, refreshToken);
    }
}
