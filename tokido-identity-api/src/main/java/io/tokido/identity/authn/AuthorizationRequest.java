package io.tokido.identity.authn;

import io.tokido.identity.claims.ClaimsRequest;
import org.apiguardian.api.API;

import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * A validated authorization request. The client, redirect URI, scopes and PKCE parameters have been checked.
 *
 * @param clientId      the requesting client; non-null
 * @param redirectUri   the redirect URI as sent; non-null
 * @param scopes        requested scopes, a subset of the client's; non-null, immutable
 * @param state         opaque client value, or null
 * @param nonce         value to copy into the ID token, or null
 * @param codeChallenge PKCE S256 challenge, or null
 * @param prompts       {@code prompt} values; non-null, immutable
 * @param maxAge        maximum age of the login, or null
 * @param loginHint     who the client expects to log in, or null; untrusted input
 * @param acrValues     requested authentication context classes in preference order; non-null, immutable
 * @param uiLocales     preferred languages in order; non-null, immutable
 * @param acrRequired   whether the login must reach one of {@code acrValues}; otherwise they are a wish
 * @param claims        user claims requested in addition to the scopes; non-null
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public record AuthorizationRequest(
        String clientId,
        String redirectUri,
        Set<String> scopes,
        String state,
        String nonce,
        String codeChallenge,
        Set<String> prompts,
        Duration maxAge,
        String loginHint,
        List<String> acrValues,
        List<String> uiLocales,
        boolean acrRequired,
        ClaimsRequest claims) {

    public AuthorizationRequest {
        Objects.requireNonNull(clientId, "clientId");
        Objects.requireNonNull(redirectUri, "redirectUri");
        scopes = scopes == null ? Set.of() : Set.copyOf(scopes);
        prompts = prompts == null ? Set.of() : Set.copyOf(prompts);
        acrValues = acrValues == null ? List.of() : List.copyOf(acrValues);
        uiLocales = uiLocales == null ? List.of() : List.copyOf(uiLocales);
        claims = claims == null ? ClaimsRequest.NONE : claims;
    }

    /** A request without the {@code claims} parameter. */
    public AuthorizationRequest(String clientId, String redirectUri, Set<String> scopes, String state, String nonce,
                                String codeChallenge, Set<String> prompts, Duration maxAge, String loginHint,
                                List<String> acrValues, List<String> uiLocales) {
        this(clientId, redirectUri, scopes, state, nonce, codeChallenge, prompts, maxAge, loginHint, acrValues,
                uiLocales, false, ClaimsRequest.NONE);
    }

    /** Whether this is an OpenID Connect request (scope {@code openid}) rather than plain OAuth 2.0. */
    public boolean isOpenId() {
        return scopes.contains("openid");
    }
}
