package io.tokido.identity.engine.grant;

import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.engine.util.Hashes;
import io.tokido.identity.grant.AccessTokenRequest;
import io.tokido.identity.grant.AuthorizationCode;
import io.tokido.identity.grant.GrantContext;
import io.tokido.identity.grant.GrantHandler;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.grant.IdTokenRequest;
import io.tokido.identity.grant.MintedToken;
import io.tokido.identity.grant.OAuthError;
import io.tokido.identity.grant.OAuthException;
import io.tokido.identity.grant.Redemption;
import io.tokido.identity.grant.TokenResponse;
import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Built-in {@code authorization_code} grant (RFC 6749 §4.1.3, RFC 7636, OpenID Connect Core §3.1.3).
 *
 * <p>The code is consumed before anything else is checked, so a failed attempt cannot be repeated with other
 * guesses. A second use by the same client revokes every token issued from the code (RFC 6749 §4.1.2).
 */
public final class AuthorizationCodeGrantHandler implements GrantHandler {

    public static final String GRANT_TYPE = "authorization_code";
    private static final Pattern VERIFIER = Pattern.compile("[A-Za-z0-9._~-]{43,128}");

    private final GrantStore grants;
    private final UserStore users;
    private final Clock clock;

    public AuthorizationCodeGrantHandler(GrantStore grants, UserStore users, Clock clock) {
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
        if (users.findBySubject(subject).filter(User::enabled).isEmpty()) {
            throw invalidGrant();
        }

        MintedToken accessToken = context.minter().mintAccessToken(new AccessTokenRequest(GRANT_TYPE, client, subject,
                code.scopes(), Set.of(), Map.of(), code.grantId()));
        String idToken = !code.scopes().contains("openid") ? null
                : context.minter().mintIdToken(new IdTokenRequest(GRANT_TYPE, client, code.authentication(),
                        code.scopes(), code.nonce(), accessToken.value())).value();
        return new TokenResponse(accessToken.value(), "Bearer",
                Duration.between(accessToken.issuedAt(), accessToken.expiresAt()), code.scopes(), idToken, null);
    }

    private AuthorizationCode redeem(String presented, RegisteredClient client, Instant now) {
        return switch (grants.redeemCode(Hashes.sha256(presented))) {
            case Redemption.Redeemed<AuthorizationCode>(AuthorizationCode code) -> code;
            case Redemption.Replayed<AuthorizationCode>(AuthorizationCode code) -> {
                if (code.clientId().equals(client.clientId())) {
                    grants.revokeGrant(code.grantId(), now);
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
