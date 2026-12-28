package io.tokido.identity.authn;

import org.apiguardian.api.API;

import java.util.Objects;

/**
 * An alternative way to log in, offered on the login page.
 *
 * @param stepId id of the {@link AuthnStep} it selects; non-null
 * @param label  text to show; non-null
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public record LoginOption(String stepId, String label) {

    /** Name of the form field that carries the chosen {@code stepId}. */
    public static final String FIELD = "login_option";

    public LoginOption {
        Objects.requireNonNull(stepId, "stepId");
        Objects.requireNonNull(label, "label");
    }
}
