package io.tokido.identity.grant;

import io.tokido.identity.authn.Authentication;
import io.tokido.identity.claims.ClaimsRequest;
import org.apiguardian.api.API;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;

/**
 * An issued refresh token. It can be used once; the response carries its successor. Only the hash is stored.
 *
 * @param tokenHash      base64url SHA-256 of the token; the lookup key; non-null
 * @param grantId        id of the user authorization; all successors share it; non-null
 * @param clientId       client the token was issued to; non-null
 * @param scopes         granted scopes; non-null, immutable
 * @param authentication the original login; non-null
 * @param grantedAt      when the user logged in or confirmed access; successors inherit it; non-null
 * @param expiresAt      end of the user authorization; successors inherit it; non-null
 * @param claims         user claims requested in addition to the scopes; successors inherit it; non-null
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.4.0")
public record RefreshToken(
        String tokenHash,
        String grantId,
        String clientId,
        Set<String> scopes,
        Authentication authentication,
        Instant grantedAt,
        Instant expiresAt,
        ClaimsRequest claims) {

    public RefreshToken {
        Objects.requireNonNull(tokenHash, "tokenHash");
        Objects.requireNonNull(grantId, "grantId");
        Objects.requireNonNull(clientId, "clientId");
        scopes = Set.copyOf(Objects.requireNonNull(scopes, "scopes"));
        Objects.requireNonNull(authentication, "authentication");
        Objects.requireNonNull(grantedAt, "grantedAt");
        Objects.requireNonNull(expiresAt, "expiresAt");
        claims = claims == null ? ClaimsRequest.NONE : claims;
    }

    /** A token of a request without the {@code claims} parameter. */
    public RefreshToken(String tokenHash, String grantId, String clientId, Set<String> scopes,
                        Authentication authentication, Instant grantedAt, Instant expiresAt) {
        this(tokenHash, grantId, clientId, scopes, authentication, grantedAt, expiresAt, ClaimsRequest.NONE);
    }
}
