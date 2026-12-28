package io.tokido.identity.authn;

import org.apiguardian.api.API;

import io.tokido.identity.client.RegisteredClient;

import java.net.URI;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;

/**
 * What an {@link AuthnStep} sees when it runs.
 *
 * @param request        the authorization request being served; non-null
 * @param client         the requesting client; non-null
 * @param input          submitted form fields or, after a redirect this step asked for, callback parameters;
 *                       empty when nothing was submitted; non-null, immutable; untrusted
 * @param state          what this step stored with its previous result; empty at first; non-null, immutable.
 *                       Users cannot read or alter it, but can go back to an earlier one, so keep attempt counters and
 *                       used one-time codes on the server
 * @param authentication result of earlier steps, or null while nobody is authenticated
 * @param callbackUri    where an external party must send the browser back to; differs per step; non-null
 * @param now            when handling of this request began, by the engine's clock. A step that creates a user or
 *                       changes the password must use it, and not a later time, for {@code User.loginsValidFrom}, or
 *                       it ends the login it is part of; non-null
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public record AuthnContext(
        AuthorizationRequest request,
        RegisteredClient client,
        Map<String, String> input,
        Map<String, String> state,
        Authentication authentication,
        URI callbackUri,
        Instant now) {

    public AuthnContext {
        Objects.requireNonNull(request, "request");
        Objects.requireNonNull(client, "client");
        input = input == null ? Map.of() : Map.copyOf(input);
        state = state == null ? Map.of() : Map.copyOf(state);
        Objects.requireNonNull(callbackUri, "callbackUri");
        Objects.requireNonNull(now, "now");
    }

    /** Omits the submitted input, which may hold a password. */
    @Override
    public String toString() {
        return "AuthnContext[client=" + client.clientId() + ", input=" + input.keySet() + "]";
    }
}
