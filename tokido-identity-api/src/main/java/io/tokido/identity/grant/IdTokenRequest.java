package io.tokido.identity.grant;

import org.apiguardian.api.API;

import io.tokido.identity.authn.Authentication;
import io.tokido.identity.client.RegisteredClient;

import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Instruction to a {@link TokenMinter} to mint an ID token.
 *
 * @param grantType      the grant that produced this token; non-null
 * @param client         the client the token is for; becomes {@code aud}; non-null
 * @param authentication who logged in, and when; non-null
 * @param scopes         granted scopes; non-null, immutable
 * @param nonce          {@code nonce} of the authorization request, or null
 * @param accessToken    access token issued alongside, for {@code at_hash}, or null
 * @param additionalClaims user claims to include; they never override a protocol claim; non-null, immutable
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public record IdTokenRequest(String grantType, RegisteredClient client, Authentication authentication,
                             Set<String> scopes, String nonce, String accessToken,
                             Map<String, Object> additionalClaims) {
    public IdTokenRequest {
        Objects.requireNonNull(grantType, "grantType");
        Objects.requireNonNull(client, "client");
        Objects.requireNonNull(authentication, "authentication");
        scopes = scopes == null ? Set.of() : Set.copyOf(scopes);
        additionalClaims = additionalClaims == null ? Map.of() : Map.copyOf(additionalClaims);
    }

    /** A request without additional claims. */
    public IdTokenRequest(String grantType, RegisteredClient client, Authentication authentication,
                          Set<String> scopes, String nonce, String accessToken) {
        this(grantType, client, authentication, scopes, nonce, accessToken, Map.of());
    }

    /** Omits the access token and personal data. */
    @Override
    public String toString() {
        return "IdTokenRequest[grantType=" + grantType + ", client=" + client.clientId() + ", scopes=" + scopes + "]";
    }
}
