package io.tokido.identity.http;

import io.tokido.identity.authn.InteractionView;
import org.apiguardian.api.API;

/**
 * Renders login and error pages. Replace the {@linkplain DefaultInteractionRenderer default} to use your own
 * design or template engine.
 *
 * <p>A form must POST to {@link InteractionView#action()} and include {@link InteractionView#CSRF_FIELD}. Escape
 * everything: the view carries request parameters. The router adds the security headers.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public interface InteractionRenderer {

    /** Return a complete HTML document for {@link InteractionView#name()}. */
    String render(InteractionView view);

    /**
     * {@code Content-Security-Policy} sent with every page. Do not add {@code form-action}: browsers apply it to the
     * redirect back to the application too. Keep {@code frame-ancestors 'none'}; it prevents clickjacking.
     */
    default String contentSecurityPolicy() {
        return "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
                + "base-uri 'none'; frame-ancestors 'none'";
    }
}
