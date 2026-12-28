package io.tokido.identity.engine.authorize;

/**
 * The opaque values the browser holds for the engine. The transport stores each in a hardened cookie.
 *
 * @param session     the login session, or null
 * @param interaction the authorization request in progress, or null
 */
public record BrowserState(String session, String interaction) {
    public static final BrowserState EMPTY = new BrowserState(null, null);

    /** Does not print the values: the session is a credential. */
    @Override
    public String toString() {
        return "BrowserState[session=" + (session != null) + ", interaction=" + (interaction != null) + "]";
    }
}
