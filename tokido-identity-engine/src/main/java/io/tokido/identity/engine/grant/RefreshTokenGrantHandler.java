package io.tokido.identity.engine.grant;

import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.engine.util.Hashes;
import io.tokido.identity.grant.GrantContext;
import io.tokido.identity.grant.GrantHandler;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.grant.OAuthError;
import io.tokido.identity.grant.OAuthException;
import io.tokido.identity.grant.Redemption;
import io.tokido.identity.grant.RefreshToken;
import io.tokido.identity.grant.TokenResponse;
import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.apiguardian.api.API;

import java.time.Clock;
import java.time.Instant;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Built-in {@code refresh_token} grant (RFC 6749 §6) with rotation: every use returns a new refresh token and ends
 * the old one. A second use of the old one means that two parties hold it, so the whole authorization is revoked
 * (RFC 9700 §4.14.2).
 */
@API(status = API.Status.INTERNAL, since = "0.9.0")
public final class RefreshTokenGrantHandler implements GrantHandler {

    public static final String GRANT_TYPE = "refresh_token";

    private final GrantStore grants;
    private final UserStore users;
    private final UserTokens tokens;
    private final Clock clock;

    public RefreshTokenGrantHandler(GrantStore grants, UserStore users, UserTokens tokens, Clock clock) {
        this.grants = Objects.requireNonNull(grants, "grants");
        this.users = Objects.requireNonNull(users, "users");
        this.tokens = Objects.requireNonNull(tokens, "tokens");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public String grantType() {
        return GRANT_TYPE;
    }

    @Override
    public TokenResponse handle(GrantContext context) {
        RegisteredClient client = context.client();
        if (!client.allowedGrantTypes().contains(GRANT_TYPE)) {
            throw new OAuthException(OAuthError.UNAUTHORIZED_CLIENT,
                    "client is not permitted to use the refresh_token grant");
        }
        String presented = context.request().parameters().get("refresh_token");
        if (presented == null || presented.isBlank()) {
            throw new OAuthException(OAuthError.INVALID_REQUEST, "missing refresh_token");
        }
        Set<String> requested = context.request().requestedScopes();
        // Checked before the token is used up, so that this mistake does not cost the client its session.
        requireSubset(requested, client.allowedScopes());

        Instant now = clock.instant();
        RefreshToken token = redeem(presented, client, now);
        if (!token.clientId().equals(client.clientId()) || !token.expiresAt().isAfter(now)
                || grants.isGrantRevoked(token.grantId())) {
            throw invalidGrant();
        }
        User user = users.findBySubject(token.authentication().subject())
                .filter(u -> u.acceptsLoginFrom(token.grantedAt()))
                .orElseThrow(RefreshTokenGrantHandler::invalidGrant);
        requireSubset(requested, token.scopes());
        // A scope withdrawn from the client since the login is no longer issued.
        Set<String> scopes = new HashSet<>(requested.isEmpty() ? token.scopes() : requested);
        scopes.retainAll(client.allowedScopes());
        return tokens.issue(context.minter(), GRANT_TYPE, client, token.grantId(), token.authentication(), scopes,
                null, token.scopes(), token.claims(), user, token.grantedAt(), token.expiresAt());
    }

    private RefreshToken redeem(String presented, RegisteredClient client, Instant now) {
        return switch (grants.redeemRefreshToken(Hashes.sha256(presented))) {
            case Redemption.Redeemed<RefreshToken>(RefreshToken token) -> token;
            case Redemption.Replayed<RefreshToken>(RefreshToken token) -> {
                if (token.clientId().equals(client.clientId())) {
                    tokens.reused(token.grantId(), client.clientId(), token.authentication().subject(),
                            GRANT_TYPE, now);
                }
                throw invalidGrant();
            }
            case Redemption.Unknown<RefreshToken>() -> throw invalidGrant();
        };
    }

    private static void requireSubset(Set<String> requested, Set<String> allowed) {
        if (!allowed.containsAll(requested)) {
            throw new OAuthException(OAuthError.INVALID_SCOPE, "the scope exceeds what was granted");
        }
    }

    private static OAuthException invalidGrant() {
        return new OAuthException(OAuthError.INVALID_GRANT, "the refresh token is invalid, expired or already used");
    }
}
