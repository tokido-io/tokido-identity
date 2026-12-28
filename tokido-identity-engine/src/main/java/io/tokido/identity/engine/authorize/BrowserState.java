package io.tokido.identity.engine.authorize;

import org.apiguardian.api.API;

/**
 * The opaque values the browser holds for the engine. The transport stores each in a hardened cookie.
 *
 * @param session     the login session, or null
 * @param interaction the authorization request in progress, or null
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public record BrowserState(String session, String interaction) {
    public static final BrowserState EMPTY = new BrowserState(null, null);

    /** Does not print the values: the session is a credential. */
    @Override
    public String toString() {
        return "BrowserState[session=" + (session != null) + ", interaction=" + (interaction != null) + "]";
    }
}
