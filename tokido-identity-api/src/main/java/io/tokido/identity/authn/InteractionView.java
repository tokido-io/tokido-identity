package io.tokido.identity.authn;

import org.apiguardian.api.API;

import io.tokido.identity.client.RegisteredClient;

import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Everything needed to render a page during an authorization request or a logout. All text that originates from the
 * request or the client registration is untrusted and must be HTML-escaped.
 *
 * @param name         page name: {@code login}, {@code login_options}, {@code consent}, {@code logout}, {@code logged_out}, {@code error}, or one chosen by an {@link AuthnStep}; non-null
 * @param action       URL the form must POST to; null for {@code error} and {@code logged_out}
 * @param csrfToken    value to submit in the {@link #CSRF_FIELD} field; null for {@code error} and {@code logged_out}
 * @param client       the requesting client, or null if unknown
 * @param request      the authorization request, or null if it was invalid or this is a logout
 * @param model        page-specific data; for {@code consent}: {@code scopes}, a sorted list, and {@code username}; non-null, immutable
 * @param error        machine-readable error to show, or null
 * @param loginOptions alternative ways to log in; non-null, immutable
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public record InteractionView(
        String name,
        String action,
        String csrfToken,
        RegisteredClient client,
        AuthorizationRequest request,
        Map<String, Object> model,
        String error,
        List<LoginOption> loginOptions) {

    /** Name of the hidden form field that carries {@link #csrfToken()}. */
    public static final String CSRF_FIELD = "_csrf";

    /** Form field answering the {@code consent} page: {@code allow} or {@code deny}. */
    public static final String CONSENT_FIELD = "consent";

    public InteractionView {
        Objects.requireNonNull(name, "name");
        model = model == null ? Map.of() : Map.copyOf(model);
        loginOptions = loginOptions == null ? List.of() : List.copyOf(loginOptions);
    }

    /** Omits the CSRF token and the model, which can hold personal data. */
    @Override
    public String toString() {
        return "InteractionView[name=" + name + ", error=" + error + "]";
    }
}
