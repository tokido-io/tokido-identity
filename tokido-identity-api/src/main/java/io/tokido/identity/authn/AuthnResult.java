package io.tokido.identity.authn;

import org.apiguardian.api.API;

import java.net.URI;
import java.util.Map;
import java.util.Objects;

/** The outcome of running one {@link AuthnStep}. */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public sealed interface AuthnResult {

    /** This step does not apply now; the next step runs. */
    record Skip() implements AuthnResult {
    }

    /**
     * This step is satisfied. The next step runs and sees {@code authentication}; it does not see the input
     * this step consumed.
     */
    record Success(Authentication authentication) implements AuthnResult {
        public Success {
            Objects.requireNonNull(authentication, "authentication");
        }
    }

    /**
     * Ask the user for input.
     *
     * @param view  name of the page to render, e.g. {@code login}; non-null
     * @param model data for the page; must not contain secrets; non-null, immutable
     * @param error machine-readable reason to show, e.g. {@code invalid_credentials}, or null
     * @param state small data this step wants back; stored encrypted in the browser, which can replay an earlier one
     *              ({@link AuthnContext#state()}); non-null, immutable
     */
    record Prompt(String view, Map<String, Object> model, String error, Map<String, String> state)
            implements AuthnResult {
        public Prompt {
            Objects.requireNonNull(view, "view");
            model = model == null ? Map.of() : Map.copyOf(model);
            state = state == null ? Map.of() : Map.copyOf(state);
        }

        public Prompt(String view, String error) {
            this(view, Map.of(), error, Map.of());
        }

        /** Omits the state, which users must not see. */
        @Override
        public String toString() {
            return "Prompt[view=" + view + ", error=" + error + ", state=" + state.keySet() + "]";
        }
    }

    /**
     * Send the browser to an external party, which returns it to {@link AuthnContext#callbackUri()}. Only this
     * step receives the callback parameters, and it must authenticate them (e.g. OAuth {@code state}).
     */
    record Redirect(URI location, Map<String, String> state) implements AuthnResult {
        public Redirect {
            Objects.requireNonNull(location, "location");
            state = state == null ? Map.of() : Map.copyOf(state);
        }

        /** Omits the state and the parameters, which can be secret. */
        @Override
        public String toString() {
            return "Redirect[host=" + location.getHost() + ", state=" + state.keySet() + "]";
        }
    }

    /**
     * This attempt did not work out, e.g. the external party reported an error. The remaining steps run without input,
     * so the user sees the login page with {@code error} and can try again or choose another way.
     *
     * @param error machine-readable reason to show; non-null
     */
    record Failed(String error) implements AuthnResult {
        public Failed {
            Objects.requireNonNull(error, "error");
        }
    }

    /** End the request; the client receives {@code access_denied}. {@code reason} is sent to the client. */
    record Deny(String reason) implements AuthnResult {
    }
}
