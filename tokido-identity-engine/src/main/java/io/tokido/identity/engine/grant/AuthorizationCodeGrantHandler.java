package io.tokido.identity.engine.grant;

import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.engine.util.Hashes;
import io.tokido.identity.grant.AuthorizationCode;
import io.tokido.identity.grant.GrantContext;
import io.tokido.identity.grant.GrantHandler;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.grant.OAuthError;
import io.tokido.identity.grant.OAuthException;
import io.tokido.identity.grant.Redemption;
import io.tokido.identity.grant.TokenResponse;
import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.apiguardian.api.API;

import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Built-in {@code authorization_code} grant (RFC 6749 §4.1.3, RFC 7636, OpenID Connect Core §3.1.3).
 *
 * <p>The code is consumed before anything else is checked, so a failed attempt cannot be repeated with other
 * guesses. A second use by the same client revokes every token issued from the code (RFC 6749 §4.1.2).
 */
@API(status = API.Status.INTERNAL, since = "0.9.0")
public final class AuthorizationCodeGrantHandler implements GrantHandler {

    public static final String GRANT_TYPE = "authorization_code";
    private static final Pattern VERIFIER = Pattern.compile("[A-Za-z0-9._~-]{43,128}");

    private final GrantStore grants;
    private final UserStore users;
    private final UserTokens tokens;
    private final Clock clock;

    public AuthorizationCodeGrantHandler(GrantStore grants, UserStore users, UserTokens tokens, Clock clock) {
        this.tokens = Objects.requireNonNull(tokens, "tokens");
        this.grants = Objects.requireNonNull(grants, "grants");
        this.users = Objects.requireNonNull(users, "users");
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
                    "client is not permitted to use the authorization_code grant");
        }
        Map<String, String> params = context.request().parameters();
        String presented = params.get("code");
        if (presented == null || presented.isBlank()) {
            throw new OAuthException(OAuthError.INVALID_REQUEST, "missing code");
        }

        Instant now = clock.instant();
        AuthorizationCode code = redeem(presented, client, now);
        if (!code.clientId().equals(client.clientId()) || !code.expiresAt().isAfter(now)) {
            throw invalidGrant();
        }
        if (!code.redirectUri().equals(params.get("redirect_uri"))) {
            throw new OAuthException(OAuthError.INVALID_GRANT, "redirect_uri does not match the authorization request");
        }
        verifyPkce(code, params.get("code_verifier"));
        String subject = code.authentication().subject();
        User user = users.findBySubject(subject).filter(u -> u.acceptsLoginFrom(code.issuedAt()))
                .orElseThrow(AuthorizationCodeGrantHandler::invalidGrant);

        // offline_access is how a client asks for a refresh token (OpenID Connect Core §11).
        boolean refreshable = code.scopes().contains("offline_access")
                && client.allowedGrantTypes().contains(RefreshTokenGrantHandler.GRANT_TYPE);
        return tokens.issue(context.minter(), GRANT_TYPE, client, code.grantId(), code.authentication(), code.scopes(),
                code.nonce(), refreshable ? code.scopes() : null,
                code.claims(), user, code.issuedAt(), tokens.refreshExpiry(now));
    }

    private AuthorizationCode redeem(String presented, RegisteredClient client, Instant now) {
        return switch (grants.redeemCode(Hashes.sha256(presented))) {
            case Redemption.Redeemed<AuthorizationCode>(AuthorizationCode code) -> code;
            case Redemption.Replayed<AuthorizationCode>(AuthorizationCode code) -> {
                if (code.clientId().equals(client.clientId())) {
                    tokens.reused(code.grantId(), client.clientId(), code.authentication().subject(),
                            GRANT_TYPE, now);
                }
                throw invalidGrant();
            }
            case Redemption.Unknown<AuthorizationCode>() -> throw invalidGrant();
        };
    }

    private static void verifyPkce(AuthorizationCode code, String verifier) {
        if (code.codeChallenge() == null) {
            // A verifier without a challenge means the challenge was stripped in transit (RFC 9700 §4.8.2).
            if (verifier != null) {
                throw new OAuthException(OAuthError.INVALID_GRANT, "code_verifier sent but no code_challenge was");
            }
            return;
        }
        if (verifier == null || !VERIFIER.matcher(verifier).matches()
                || !Hashes.equal(Hashes.sha256(verifier), code.codeChallenge())) {
            throw new OAuthException(OAuthError.INVALID_GRANT, "code_verifier does not match the code_challenge");
        }
    }

    private static OAuthException invalidGrant() {
        return new OAuthException(OAuthError.INVALID_GRANT, "the authorization code is invalid, expired or already used");
    }
}
