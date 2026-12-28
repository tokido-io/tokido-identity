package io.tokido.identity.engine.authorize;

import io.tokido.identity.authn.InteractionView;
import org.apiguardian.api.API;

import java.util.Objects;

/**
 * What the transport must do next, plus the {@link BrowserState} the browser must hold afterwards: a null member
 * means the cookie must be removed if the browser has it.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public sealed interface AuthorizeResult {

    BrowserState browser();

    /** Redirect the browser with {@code 303 See Other}, so a submitted form is never re-posted. */
    record Redirect(String location, BrowserState browser) implements AuthorizeResult {
        public Redirect {
            Objects.requireNonNull(location, "location");
            Objects.requireNonNull(browser, "browser");
        }

        /** Omits the parameters, which can hold a code. */
        @Override
        public String toString() {
            return "Redirect[location=" + location.replaceAll("[?#].*", "") + "]";
        }
    }

    /** Render a page. */
    record Page(InteractionView view, BrowserState browser) implements AuthorizeResult {
        public Page {
            Objects.requireNonNull(view, "view");
            Objects.requireNonNull(browser, "browser");
        }
    }

    /**
     * Render an error page. Used when redirecting is unsafe (unknown client, bad redirect URI) or impossible
     * (the login expired).
     */
    record Failure(InteractionView view, BrowserState browser) implements AuthorizeResult {
        public Failure {
            Objects.requireNonNull(view, "view");
            Objects.requireNonNull(browser, "browser");
        }
    }
}
