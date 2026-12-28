package io.tokido.identity.engine.authorize;

import com.nimbusds.jwt.JWTClaimsSet;
import io.tokido.identity.authn.Authentication;
import io.tokido.identity.authn.InteractionView;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.engine.Discovery;
import io.tokido.identity.event.IdentityEvent;
import io.tokido.identity.grant.OAuthError;

import java.time.Duration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

/**
 * Ends the login session (OpenID Connect RP-Initiated Logout 1.0). A request that proves itself with an ID token of
 * the session's user takes effect at once; for any other the user must confirm, or any site could log users out.
 *
 * <p>The confirmation page needs no cookie: its form carries a sealed value bound to the session it was shown for,
 * which another site cannot obtain.
 */
final class LogoutEndpoint {

    private static final String PURPOSE = "tokido-logout";
    private static final List<String> PARAMETERS =
            List.of("id_token_hint", "client_id", "post_logout_redirect_uri", "state");
    private static final Duration CONFIRMATION_TTL = Duration.ofMinutes(15);

    private final AuthorizationEndpoint.Config config;
    private final StateSealer sealer;
    private final Function<String, Optional<Authentication>> sessions;
    private final String uri;

    /** Where to go afterwards; {@code uri} is registered for the client, or null. */
    private record Target(String clientId, String uri, String state) {
    }

    LogoutEndpoint(AuthorizationEndpoint.Config config, StateSealer sealer,
                   Function<String, Optional<Authentication>> sessions) {
        this.config = config;
        this.sealer = sealer;
        this.sessions = sessions;
        this.uri = Discovery.endpoint(config.issuer(), "end_session").toString();
    }

    AuthorizeResult handle(Map<String, String> params, Set<String> duplicates, boolean post, BrowserState browser) {
        if (!duplicates.isEmpty()) {
            throw new AuthorizeException(OAuthError.INVALID_REQUEST, "a parameter is repeated", null, null);
        }
        Authentication session = sessions.apply(browser.session()).orElse(null);
        if (post && params.containsKey(InteractionView.CSRF_FIELD)) {
            return confirmed(params.get(InteractionView.CSRF_FIELD), session);
        }
        if (post && browser.session() == null) {
            // Browsers withhold SameSite=Lax cookies from a form another site posts, but send them after a redirect.
            Map<String, String> known = new LinkedHashMap<>();
            PARAMETERS.forEach(name -> known.put(name, params.get(name)));
            return new AuthorizeResult.Redirect(AuthorizationEndpoint.append(uri, known), browser);
        }

        Optional<JWTClaimsSet> hint = Optional.ofNullable(params.get("id_token_hint")).flatMap(config.hints()::idToken);
        String clientId = Optional.ofNullable(params.get("client_id")).filter(id -> !id.isBlank()).orElse(null);
        if (hint.isPresent()) {
            List<String> audience = hint.get().getAudience();
            if (clientId != null && !audience.contains(clientId)) {
                throw new AuthorizeException(OAuthError.INVALID_REQUEST, "id_token_hint is for another client", null, null);
            }
            clientId = audience.isEmpty() ? null : audience.getFirst();
        }
        RegisteredClient client = clientId == null ? null : config.clients().findById(clientId).orElse(null);
        String redirect = params.get("post_logout_redirect_uri");
        boolean registered = client != null && redirect != null && client.postLogoutRedirectUris().contains(redirect);
        Target target = new Target(client == null ? null : client.clientId(), registered ? redirect : null,
                params.get("state"));
        if (session == null) {
            return finish(target, null);
        }
        boolean proven = hint.map(JWTClaimsSet::getSubject).filter(session.subject()::equals).isPresent();
        if (proven && (redirect == null || registered)) {
            return finish(target, session);
        }
        return new AuthorizeResult.Page(new InteractionView("logout", uri, seal(target, session), client, null,
                Map.of(), null, List.of()), browser);
    }

    private AuthorizeResult confirmed(String sealed, Authentication session) {
        Map<String, Object> m = sealer.open(PURPOSE, sealed)
                .filter(v -> Interaction.epoch(v.get("exp")).isAfter(config.clock().instant()))
                .filter(v -> session == null || session.subject().equals(v.get("sub"))
                        && session.authTime().getEpochSecond() == Interaction.epoch(v.get("auth_time")).getEpochSecond())
                .orElseThrow(() -> new AuthorizeException(OAuthError.INVALID_REQUEST,
                        "this page has expired; please sign out again", null, null));
        return finish(new Target((String) m.get("client"), (String) m.get("uri"), (String) m.get("state")), session);
    }

    private String seal(Target target, Authentication session) {
        Map<String, Object> m = new HashMap<>();
        m.put("sub", session.subject());
        m.put("auth_time", session.authTime().getEpochSecond());
        m.put("exp", config.clock().instant().plus(CONFIRMATION_TTL).getEpochSecond());
        m.put("client", target.clientId());
        m.put("uri", target.uri());
        m.put("state", target.state());
        m.values().removeIf(Objects::isNull);
        return sealer.seal(PURPOSE, m);
    }

    private AuthorizeResult finish(Target target, Authentication session) {
        if (session != null) {
            config.events().publish(new IdentityEvent.LoggedOut(config.clock().instant(), target.clientId(),
                    session.subject()));
        }
        // The login in progress goes too: it may already know the user.
        if (target.uri() == null) {
            return new AuthorizeResult.Page(new InteractionView("logged_out", null, null, null, null, Map.of(), null,
                    List.of()), BrowserState.EMPTY);
        }
        Map<String, String> response = new HashMap<>();
        response.put("state", target.state());
        return new AuthorizeResult.Redirect(AuthorizationEndpoint.append(target.uri(), response), BrowserState.EMPTY);
    }
}
