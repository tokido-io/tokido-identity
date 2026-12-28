package io.tokido.identity.authn;

import org.apiguardian.api.API;

import java.util.Optional;
import java.util.Set;

/**
 * Plugin extension point for authenticating users. Registered steps run in order; each may be skipped,
 * succeed, prompt the user, redirect elsewhere, or deny. The user is logged in when every step has been
 * skipped or has succeeded and at least one produced an {@link Authentication}.
 *
 * <p>Steps are stateless singletons: they are re-run from the start of the list on every submission, and
 * steps that already succeeded in this login are not run again. A primary step (password, federation) should
 * return {@link AuthnResult.Skip} when {@link AuthnContext#authentication()} is already set.
 *
 * <p>Two steps run before the others: one the user picked through its {@link #loginOption()}, and one whose external
 * party sends the browser back.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public interface AuthnStep {

    /** Unique, stable id of letters, digits, {@code -} and {@code _}. Part of {@link AuthnContext#callbackUri()}. */
    String id();

    /**
     * Authentication context classes ({@code acr}) a login with this step can reach. Advertised to clients, which may
     * demand one: see {@link AuthorizationRequest#acrRequired()}.
     */
    default Set<String> acrValues() {
        return Set.of();
    }

    /**
     * Whether the user can stay logged in for this request instead of running the steps again. Asked for every step
     * when there is a session, which is {@link AuthnContext#authentication()}; one {@code false} makes the user log in
     * again. Override this if the step depends on the client or the request: with a session, no step runs.
     */
    default boolean acceptsSession(AuthnContext context) {
        return true;
    }

    /** Run this step. Must not throw for bad user input; return a prompt with an error instead. */
    AuthnResult authenticate(AuthnContext context);

    /**
     * A choice to show on the login page, such as "Sign in with Example". When the user picks it, the form
     * submits {@link LoginOption#FIELD} with this step's {@link #id()}.
     */
    default Optional<LoginOption> loginOption() {
        return Optional.empty();
    }
}
