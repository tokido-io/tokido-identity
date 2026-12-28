package io.tokido.identity.engine.userinfo;

import io.tokido.identity.grant.OAuthError;
import org.apiguardian.api.API;

import java.util.Map;

/** Outcome of a UserInfo request; the transport maps it to HTTP (RFC 6750 §3). */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public sealed interface UserInfoResult {

    /** @param claims the released claims, including {@code sub} */
    record Success(Map<String, Object> claims) implements UserInfoResult {
    }

    /** @param error {@code INVALID_TOKEN} or {@code INSUFFICIENT_SCOPE} */
    record Error(OAuthError error, String description) implements UserInfoResult {
    }
}
