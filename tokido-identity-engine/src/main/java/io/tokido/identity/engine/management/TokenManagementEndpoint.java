package io.tokido.identity.engine.management;

import com.nimbusds.jwt.JWTClaimsSet;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.engine.Events;
import io.tokido.identity.engine.client.ClientAuthenticator;
import io.tokido.identity.engine.grant.TokenResult;
import io.tokido.identity.engine.signing.OwnTokens;
import io.tokido.identity.engine.util.Hashes;
import io.tokido.identity.event.IdentityEvent;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.grant.OAuthError;
import io.tokido.identity.grant.OAuthException;
import io.tokido.identity.grant.RefreshToken;
import org.apiguardian.api.API;

import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/** Token introspection (RFC 7662) and revocation (RFC 7009). */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public final class TokenManagementEndpoint {

    private static final System.Logger LOG = System.getLogger(TokenManagementEndpoint.class.getName());

    private final ClientAuthenticator authenticator;
    private final ActiveTokens activeTokens;
    private final OwnTokens tokens;
    private final GrantStore grants;
    private final Events events;
    private final Clock clock;

    /** @param grants null if tokens cannot be revoked */
    @API(status = API.Status.INTERNAL, since = "0.9.0")
    public TokenManagementEndpoint(ClientAuthenticator authenticator, ActiveTokens activeTokens, OwnTokens tokens,
                                   GrantStore grants, Events events, Clock clock) {
        this.authenticator = Objects.requireNonNull(authenticator, "authenticator");
        this.activeTokens = Objects.requireNonNull(activeTokens, "activeTokens");
        this.tokens = Objects.requireNonNull(tokens, "tokens");
        this.grants = grants;
        this.events = Objects.requireNonNull(events, "events");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public boolean supportsRevocation() {
        return grants != null;
    }

    /**
     * Report whether an access token is active. Any client with a secret may ask: the token is a signed JWT, so whoever
     * holds it can read its claims anyway. Refresh tokens are reported as inactive, since no API should receive one.
     */
    public ManagementResult introspect(String authorizationHeader, Map<String, String> form) {
        return guarded(authorizationHeader, form, client -> {
            if (client.isPublic()) {
                throw new OAuthException(OAuthError.INVALID_CLIENT, "introspection needs a client with a secret");
            }
            Optional<JWTClaimsSet> claims = activeTokens.find(token(form));
            if (claims.isEmpty()) {
                return Map.of("active", false);
            }
            Map<String, Object> body = new LinkedHashMap<>(claims.get().toJSONObject());
            body.put("active", true);
            body.put("token_type", "Bearer");
            return body;
        });
    }

    /**
     * Revoke a token of the calling client. A refresh token takes the whole login with it, an access token only itself.
     * An unknown token is a success: it is as invalid as the caller wants it to be.
     */
    public ManagementResult revoke(String authorizationHeader, Map<String, String> form) {
        if (grants == null) {
            throw new IllegalStateException("revocation needs a grantStore");
        }
        return guarded(authorizationHeader, form, client -> {
            String token = token(form);
            Instant now = clock.instant();
            Optional<RefreshToken> refreshToken = grants.findRefreshToken(Hashes.sha256(token));
            if (refreshToken.isPresent()) {
                RefreshToken found = refreshToken.get();
                requireOwner(client, found.clientId());
                grants.revokeGrant(found.grantId(), now);
                events.publish(new IdentityEvent.TokenRevoked(now, client.clientId(),
                        found.authentication().subject(), "refresh_token"));
                return Map.of();
            }
            tokens.verifyAccessToken(token, now).ifPresent(claims -> {
                requireOwner(client, claims.getClaim("client_id"));
                grants.revokeAccessToken(claims.getJWTID(), claims.getExpirationTime().toInstant());
                events.publish(new IdentityEvent.TokenRevoked(now, client.clientId(), claims.getSubject(),
                        "access_token"));
            });
            return Map.of();
        });
    }

    private ManagementResult guarded(String authorizationHeader, Map<String, String> form,
                                     Function<RegisteredClient, Map<String, Object>> action) {
        RegisteredClient client = null;
        TokenResult.Error error;
        try {
            client = authenticator.authenticate(authorizationHeader, form);
            return new ManagementResult.Success(action.apply(client));
        } catch (OAuthException e) {
            error = new TokenResult.Error(e.error(), e.getMessage(), e.basicChallenge());
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "unexpected error handling token management request", e);
            error = new TokenResult.Error(OAuthError.SERVER_ERROR, "internal error", false);
        }
        events.publish(new IdentityEvent.TokenRefused(clock.instant(), client == null ? null : client.clientId(),
                error.error()));
        return new ManagementResult.Failure(error);
    }

    private static String token(Map<String, String> form) {
        String token = form.get("token");
        if (token == null || token.isBlank()) {
            throw new OAuthException(OAuthError.INVALID_REQUEST, "missing token");
        }
        return token;
    }

    private static void requireOwner(RegisteredClient client, Object owner) {
        if (!client.clientId().equals(owner)) {
            throw new OAuthException(OAuthError.INVALID_GRANT, "the token was issued to another client");
        }
    }
}
