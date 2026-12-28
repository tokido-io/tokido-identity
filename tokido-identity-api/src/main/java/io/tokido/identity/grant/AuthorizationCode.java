package io.tokido.identity.grant;

import org.apiguardian.api.API;

import io.tokido.identity.authn.Authentication;
import io.tokido.identity.claims.ClaimsRequest;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;

/**
 * An issued authorization code. Only the hash of the code is stored.
 *
 * @param codeHash       base64url SHA-256 of the code; the lookup key; non-null
 * @param grantId        id of this user authorization, shared by every token derived from it; non-null
 * @param clientId       client the code was issued to; non-null
 * @param redirectUri    redirect URI the token request must repeat; non-null
 * @param scopes         granted scopes; non-null, immutable
 * @param nonce          {@code nonce} of the request, or null
 * @param codeChallenge  PKCE S256 challenge, or null
 * @param authentication who logged in, and when; non-null
 * @param issuedAt       when the login behind the code began, which can be long ago; compared with {@code User.loginsValidFrom}; non-null
 * @param expiresAt      non-null
 * @param claims         user claims requested in addition to the scopes; non-null
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public record AuthorizationCode(
        String codeHash,
        String grantId,
        String clientId,
        String redirectUri,
        Set<String> scopes,
        String nonce,
        String codeChallenge,
        Authentication authentication,
        Instant issuedAt,
        Instant expiresAt,
        ClaimsRequest claims) {

    public AuthorizationCode {
        Objects.requireNonNull(codeHash, "codeHash");
        Objects.requireNonNull(grantId, "grantId");
        Objects.requireNonNull(clientId, "clientId");
        Objects.requireNonNull(redirectUri, "redirectUri");
        scopes = Set.copyOf(Objects.requireNonNull(scopes, "scopes"));
        Objects.requireNonNull(authentication, "authentication");
        Objects.requireNonNull(issuedAt, "issuedAt");
        Objects.requireNonNull(expiresAt, "expiresAt");
        claims = claims == null ? ClaimsRequest.NONE : claims;
    }

    /** A code of a request without the {@code claims} parameter. */
    public AuthorizationCode(String codeHash, String grantId, String clientId, String redirectUri, Set<String> scopes,
                             String nonce, String codeChallenge, Authentication authentication, Instant issuedAt,
                             Instant expiresAt) {
        this(codeHash, grantId, clientId, redirectUri, scopes, nonce, codeChallenge, authentication, issuedAt,
                expiresAt, ClaimsRequest.NONE);
    }
}
