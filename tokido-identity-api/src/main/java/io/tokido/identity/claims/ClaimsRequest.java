package io.tokido.identity.claims;

import org.apiguardian.api.API;

import java.util.Set;

/**
 * User claims requested one by one with the {@code claims} parameter (OpenID Connect Core §5.5), in addition to those
 * the scopes release. Holds only claims the client may have.
 *
 * @param userInfo claims to return from UserInfo; non-null, immutable
 * @param idToken  claims to put into the ID token; non-null, immutable
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.10.0")
public record ClaimsRequest(Set<String> userInfo, Set<String> idToken) {

    public static final ClaimsRequest NONE = new ClaimsRequest(Set.of(), Set.of());

    public ClaimsRequest {
        userInfo = userInfo == null ? Set.of() : Set.copyOf(userInfo);
        idToken = idToken == null ? Set.of() : Set.copyOf(idToken);
    }
}
