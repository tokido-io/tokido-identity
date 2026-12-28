package io.tokido.identity.engine.authorize;

import io.tokido.identity.authn.Authentication;
import io.tokido.identity.authn.AuthnContext;
import io.tokido.identity.authn.AuthnResult;
import io.tokido.identity.authn.AuthnStep;
import io.tokido.identity.authn.AuthorizationRequest;
import io.tokido.identity.authn.InteractionView;
import io.tokido.identity.authn.LoginOption;
import io.tokido.identity.client.ClientStore;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.consent.Consent;
import io.tokido.identity.consent.ConsentStore;
import io.tokido.identity.engine.Events;
import io.tokido.identity.engine.IdTokenHints;
import io.tokido.identity.event.IdentityEvent;
import io.tokido.identity.engine.userinfo.ScopeClaims;
import io.tokido.identity.engine.util.Hashes;
import io.tokido.identity.grant.AuthorizationCode;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.grant.OAuthError;
import io.tokido.identity.key.EncryptionKeyStore;
import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.apiguardian.api.API;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

/**
 * The interactive half of the authorization code flow: validates the request, authenticates the user by running the
 * {@link AuthnStep} pipeline across as many round trips as it needs, and issues a code. Holds no state between
 * calls; everything lives in the browser, sealed by {@link StateSealer}.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public final class AuthorizationEndpoint {

    /** Browsers drop cookies above 4096 bytes including name and attributes. */
    private static final int MAX_SEALED_LENGTH = 3800;
    private static final String SESSION_PURPOSE = "tokido-session";
    private static final System.Logger LOG = System.getLogger(AuthorizationEndpoint.class.getName());

    /**
     * Collaborators and settings.
     *
     * @param issuer         issuer identifier, returned as {@code iss} (RFC 9207)
     * @param loginUri       page that renders and accepts the login form
     * @param callbackUri    prefix of where external identity providers return to; the step id follows
     * @param consents       remembered consent, or null to ask every time
     * @param scopeClaims    which claims a client may ask for
     * @param events         receives login and consent events
     * @param secrets        source of unguessable values
     * @param codeTtl        lifetime of an authorization code
     * @param interactionTtl time the user has to log in
     * @param sessionTtl     absolute lifetime of a login session
     */
    @API(status = API.Status.INTERNAL, since = "0.9.0")
    public record Config(URI issuer, URI loginUri, URI callbackUri, ClientStore clients, UserStore users,
                         GrantStore grants, ConsentStore consents, EncryptionKeyStore encryptionKeys, List<AuthnStep> steps,
                         IdTokenHints hints, ScopeClaims scopeClaims, Events events, Clock clock, Supplier<String> secrets,
                         Duration codeTtl, Duration interactionTtl, Duration sessionTtl) {
    }

    private final Config config;
    private final RequestParser parser;
    private final LogoutEndpoint logout;
    private final StateSealer sealer;
    private final Set<String> stepIds;
    private final List<LoginOption> loginOptions;

    @API(status = API.Status.INTERNAL, since = "0.9.0")
    public AuthorizationEndpoint(Config config) {
        this.config = Objects.requireNonNull(config, "config");
        this.parser = new RequestParser(config.clients(), config.scopeClaims());
        this.sealer = new StateSealer(config.encryptionKeys());
        this.logout = new LogoutEndpoint(config, sealer,
                sealed -> openSession(sealed).map(Login::authentication));
        Set<String> ids = new HashSet<>();
        for (AuthnStep step : config.steps()) {
            if (!step.id().matches("[A-Za-z0-9_-]+")) {
                throw new IllegalArgumentException("AuthnStep id must consist of letters, digits, - and _: "
                        + step.id());
            }
            if (!ids.add(step.id())) {
                throw new IllegalArgumentException("duplicate AuthnStep id: " + step.id());
            }
        }
        if (ids.isEmpty()) {
            throw new IllegalArgumentException("at least one AuthnStep is required");
        }
        this.stepIds = Set.copyOf(ids);
        this.loginOptions = config.steps().stream().map(AuthnStep::loginOption).flatMap(Optional::stream).toList();
    }

    /** Ids of the configured steps; each has its own callback. */
    public Set<String> stepIds() {
        return stepIds;
    }

    /** Authentication context classes a login can reach. */
    public List<String> acrValues() {
        return config.steps().stream().flatMap(step -> step.acrValues().stream()).distinct().sorted().toList();
    }

    /** Handle a request to the authorization endpoint. */
    public AuthorizeResult authorize(Map<String, String> params, Set<String> duplicates, BrowserState browser) {
        return guarded(browser, () -> {
            RequestParser.Parsed parsed = parser.parse(params, duplicates);
            AuthorizationRequest request = parsed.request();
            Optional<Login> session = openSession(browser.session());
            Interaction interaction = new Interaction(config.secrets().get(),
                    config.clock().instant().plus(config.interactionTtl()), params, Set.of(), Map.of(), null, null, null);
            if (session.isPresent() && satisfies(session.get().authentication(), parsed, params.get("id_token_hint"))) {
                return finish(interaction, parsed, session.get(), browser.session(), null, false);
            }
            if (request.prompts().contains("none")) {
                throw new AuthorizeException(OAuthError.LOGIN_REQUIRED, "the user is not logged in",
                        request.redirectUri(), request.state());
            }
            return run(interaction, Map.of(), false, parsed, browser.session(), false);
        });
    }

    /**
     * Handle a request to the end-session endpoint, or the submitted confirmation page.
     *
     * @param post whether the parameters came in a form
     */
    public AuthorizeResult logout(Map<String, String> params, Set<String> duplicates, boolean post,
                                  BrowserState browser) {
        return guarded(browser, () -> logout.handle(params, duplicates, post, browser));
    }

    /** Show the page for the login in progress, e.g. after a reload. */
    public AuthorizeResult resume(BrowserState browser) {
        return guarded(browser, () -> {
            Interaction interaction = openInteraction(browser).orElseThrow(AuthorizationEndpoint::expired);
            return run(interaction, Map.of(), false, reparse(interaction), browser.session(), true);
        });
    }

    /** Handle a submitted login form. */
    public AuthorizeResult submit(Map<String, String> form, BrowserState browser) {
        return guarded(browser, () -> {
            Interaction interaction = openInteraction(browser).orElseThrow(AuthorizationEndpoint::expired);
            String csrf = form.get(InteractionView.CSRF_FIELD);
            if (csrf == null || !Hashes.equal(csrf, interaction.csrf())) {
                throw expired();
            }
            return run(interaction, form, false, reparse(interaction), browser.session(), true);
        });
    }

    /**
     * Handle the return from an external party that a step redirected to. Only that step sees the parameters. If the
     * login is not waiting for it, e.g. after a reload, they are ignored and the current page is shown.
     */
    public AuthorizeResult callback(String stepId, Map<String, String> params, BrowserState browser) {
        return guarded(browser, () -> {
            Interaction interaction = openInteraction(browser).orElseThrow(AuthorizationEndpoint::expired);
            if (!stepId.equals(interaction.pendingStep())) {
                return run(interaction, Map.of(), false, reparse(interaction), browser.session(), true);
            }
            return run(interaction, params, true, reparse(interaction), browser.session(), true);
        });
    }

    private AuthorizeResult run(Interaction interaction, Map<String, String> input, boolean external,
                                RequestParser.Parsed parsed, String session, boolean onLoginPage) {
        AuthorizationRequest request = parsed.request();
        // Taken before anything is checked: if the user is disabled or gets a new password meanwhile, this login is over.
        Instant started = now();
        Authentication authentication = interaction.authentication();
        // The login keeps the date of its first step. A newer one could be later than a password reset that is not
        // committed yet.
        Instant at = authentication == null ? started : interaction.authenticatedAt();
        if (authentication != null && !accepts(authentication, at)) {
            // Disabled or password reset since the first step: start over.
            return run(new Interaction(interaction.csrf(), interaction.expiresAt(), interaction.params(), Set.of(),
                    Map.of(), null, null, null), Map.of(), false, parsed, session, onLoginPage);
        }
        Set<String> completed = new HashSet<>(interaction.completed());
        if (completed.containsAll(stepIds)) {
            return finish(interaction, parsed, new Login(authentication, at), session,
                    external ? null : input.get(InteractionView.CONSENT_FIELD), onLoginPage);
        }
        Map<String, Map<String, String>> states = new HashMap<>(interaction.stepState());
        Map<String, String> remaining = input;
        String failure = null;
        String last = config.steps().stream().map(AuthnStep::id).filter(completed::contains)
                .reduce((first, second) -> second).orElse(null);

        List<AuthnStep> queue = new ArrayList<>(
                inOrder(external ? interaction.pendingStep() : input.get(LoginOption.FIELD), external));
        List<AuthnStep> skipped = new ArrayList<>();
        for (int i = 0; i < queue.size(); i++) {
            AuthnStep step = queue.get(i);
            if (completed.contains(step.id())) {
                continue;
            }
            Map<String, String> visible =
                    external && !step.id().equals(interaction.pendingStep()) ? Map.of() : remaining;
            AuthnResult result = step.authenticate(new AuthnContext(request, parsed.client(), visible,
                    states.getOrDefault(step.id(), Map.of()), authentication,
                    URI.create(config.callbackUri() + "/" + step.id()),
                    started));
            Authentication known = result instanceof AuthnResult.Success s ? s.authentication() : authentication;
            if (known != null && !at.equals(started) && changedPassword(known, started)) {
                at = started;
            }
            switch (result) {
                case AuthnResult.Skip ignored -> {
                    if (authentication == null) {
                        skipped.add(step);
                    }
                }
                case AuthnResult.Success success -> {
                    // A second factor that skipped because nobody was known yet gets its turn now.
                    queue.addAll(skipped);
                    skipped.clear();
                    authentication = success.authentication();
                    completed.add(step.id());
                    last = step.id();
                    states.remove(step.id());
                    remaining = Map.of();
                }
                case AuthnResult.Failed failed -> {
                    loginFailed(request, step.id(), authentication, failed.error());
                    failure = failed.error();
                    states.remove(step.id());
                    remaining = Map.of();
                }
                case AuthnResult.Deny deny -> {
                    loginFailed(request, step.id(), authentication, deny.reason());
                    throw new AuthorizeException(OAuthError.ACCESS_DENIED, deny.reason(), request.redirectUri(),
                            request.state());
                }
                case AuthnResult.Redirect redirect -> {
                    states.put(step.id(), redirect.state());
                    return new AuthorizeResult.Redirect(redirect.location().toString(), new BrowserState(session,
                            seal(interaction, completed, states, step.id(), authentication, at, request)));
                }
                case AuthnResult.Prompt prompt -> {
                    if (prompt.error() != null) {
                        loginFailed(request, step.id(), authentication, prompt.error());
                    }
                    states.put(step.id(), prompt.state());
                    BrowserState browser = new BrowserState(session,
                            seal(interaction, completed, states, null, authentication, at, request));
                    if (!onLoginPage) {
                        return new AuthorizeResult.Redirect(config.loginUri().toString(), browser);
                    }
                    return new AuthorizeResult.Page(new InteractionView(prompt.view(), config.loginUri().toString(),
                            interaction.csrf(), parsed.client(), request, prompt.model(),
                            prompt.error() != null ? prompt.error() : failure,
                            authentication == null ? loginOptions : List.of()), browser);
                }
            }
        }
        if (authentication == null && !loginOptions.isEmpty()) {
            // No step has a page of its own; let the user choose.
            BrowserState browser = new BrowserState(session,
                    seal(interaction, completed, states, null, null, null, request));
            return !onLoginPage ? new AuthorizeResult.Redirect(config.loginUri().toString(), browser)
                    : new AuthorizeResult.Page(new InteractionView("login_options", config.loginUri().toString(),
                            interaction.csrf(), parsed.client(), request, Map.of(), failure, loginOptions), browser);
        }
        if (authentication == null) {
            throw new IllegalStateException("every AuthnStep was skipped; nobody is authenticated");
        }
        String hint = interaction.params().get("id_token_hint");
        String expected = parsed.subject() != null || hint == null ? parsed.subject()
                : config.hints().subject(hint).orElse(null);
        if (expected != null && !expected.equals(authentication.subject())) {
            loginFailed(request, last, authentication, "different_user");
            throw new AuthorizeException(OAuthError.LOGIN_REQUIRED, "a different user logged in than the client expects",
                    request.redirectUri(), request.state());
        }
        if (!reachesAcr(authentication, request)) {
            loginFailed(request, last, authentication, "unmet_acr");
            throw new AuthorizeException(OAuthError.UNMET_AUTHENTICATION_REQUIREMENTS,
                    "the login does not reach the required acr", request.redirectUri(), request.state());
        }
        if (!accepts(authentication, at)) {
            loginFailed(request, last, authentication, "user_unavailable");
            throw new AuthorizeException(OAuthError.ACCESS_DENIED, "the user account is not available",
                    request.redirectUri(), request.state());
        }
        config.events().publish(new IdentityEvent.LoginSucceeded(config.clock().instant(), request.clientId(),
                authentication.subject(), authentication.amr()));
        return finish(interaction, parsed, new Login(authentication, at), sealSession(authentication, at), null,
                onLoginPage);
    }

    /**
     * The steps, starting with the one that is to handle the input.
     *
     * @param trusted false if {@code first} was submitted by the user, who may only choose among the login options
     */
    private List<AuthnStep> inOrder(String first, boolean trusted) {
        if (first == null || !trusted && loginOptions.stream().noneMatch(o -> o.stepId().equals(first))) {
            return config.steps();
        }
        List<AuthnStep> steps = new ArrayList<>(config.steps());
        steps.sort(Comparator.comparing(step -> !step.id().equals(first)));
        return steps;
    }

    private void loginFailed(AuthorizationRequest request, String step, Authentication known, String reason) {
        config.events().publish(new IdentityEvent.LoginFailed(config.clock().instant(), request.clientId(), step,
                known == null ? null : known.subject(), reason));
    }

    /**
     * The user is known; ask for consent if needed, then issue the code. A pending consent is an interaction in which
     * every step is completed.
     *
     * @param answer the submitted consent field, or null
     */
    private AuthorizeResult finish(Interaction interaction, RequestParser.Parsed parsed, Login login,
                                   String session, String answer, boolean onLoginPage) {
        Authentication authentication = login.authentication();
        AuthorizationRequest request = parsed.request();
        User user = config.users().findBySubject(authentication.subject()).filter(User::enabled)
                .orElseThrow(() -> new AuthorizeException(OAuthError.ACCESS_DENIED, "the user account is not available",
                        request.redirectUri(), request.state()));
        Set<String> allowed = config.consents() == null ? Set.of()
                : config.consents().find(user.subject(), request.clientId()).map(Consent::scopes).orElse(Set.of());
        Set<String> scopes = config.scopeClaims()
                .withScopesOf(request.claims(), request.scopes(), allowed, parsed.client());
        boolean ask = request.prompts().contains("consent")
                || parsed.client().requireConsent() && !allowed.containsAll(scopes);
        if (ask && ("deny".equals(answer) || "allow".equals(answer))) {
            config.events().publish(new IdentityEvent.ConsentAnswered(config.clock().instant(), request.clientId(),
                    user.subject(), scopes, "allow".equals(answer)));
        }
        if (ask && "deny".equals(answer)) {
            throw new AuthorizeException(OAuthError.ACCESS_DENIED, "the user denied the request",
                    request.redirectUri(), request.state());
        }
        if (ask && !"allow".equals(answer)) {
            if (request.prompts().contains("none")) {
                throw new AuthorizeException(OAuthError.CONSENT_REQUIRED, "the user has not consented",
                        request.redirectUri(), request.state());
            }
            BrowserState browser = new BrowserState(session,
                    seal(interaction, stepIds, Map.of(), null, authentication, login.at(), request));
            if (!onLoginPage) {
                return new AuthorizeResult.Redirect(config.loginUri().toString(), browser);
            }
            return new AuthorizeResult.Page(new InteractionView("consent", config.loginUri().toString(),
                    interaction.csrf(), parsed.client(), request, Map.of("scopes",
                    scopes.stream().sorted().toList(), "username", user.username()), null, List.of()),
                    browser);
        }
        if (ask && config.consents() != null) {
            Set<String> remembered = new HashSet<>(allowed);
            remembered.addAll(scopes);
            config.consents().save(new Consent(user.subject(), request.clientId(), remembered, config.clock().instant()));
        }
        return issueCode(request, login, new BrowserState(session, null));
    }

    private AuthorizeResult issueCode(AuthorizationRequest request, Login login, BrowserState browser) {
        String code = config.secrets().get();
        config.grants().saveCode(new AuthorizationCode(Hashes.sha256(code), config.secrets().get(),
                request.clientId(), request.redirectUri(), request.scopes(), request.nonce(),
                request.codeChallenge(), login.authentication(), login.at(),
                config.clock().instant().plus(config.codeTtl()),
                request.claims()));
        Map<String, String> response = new LinkedHashMap<>();
        response.put("code", code);
        response.put("state", request.state());
        response.put("iss", config.issuer().toString());
        return new AuthorizeResult.Redirect(append(request.redirectUri(), response), browser);
    }

    private static boolean reachesAcr(Authentication authentication, AuthorizationRequest request) {
        return !request.acrRequired() || authentication.acr() != null
                && request.acrValues().contains(authentication.acr());
    }

    private boolean satisfies(Authentication session, RequestParser.Parsed parsed, String idTokenHint) {
        AuthorizationRequest request = parsed.request();
        if (!reachesAcr(session, request) || parsed.subject() != null && !parsed.subject().equals(session.subject())) {
            return false;
        }
        if (request.prompts().contains("login") || request.prompts().contains("select_account")) {
            return false;
        }
        if (request.maxAge() != null) {
            Duration age = Duration.between(session.authTime(), config.clock().instant());
            if (request.maxAge().isZero() || age.compareTo(request.maxAge()) > 0) {
                return false;
            }
        }
        for (AuthnStep step : config.steps()) {
            if (!step.acceptsSession(new AuthnContext(request, parsed.client(), Map.of(), Map.of(), session,
                    URI.create(config.callbackUri() + "/" + step.id()), config.clock().instant()))) {
                return false;
            }
        }
        // A hint for another user means the client expects a different login (OpenID Connect Core §3.1.2.1).
        return idTokenHint == null
                || config.hints().subject(idTokenHint).filter(session.subject()::equals).isPresent();
    }

    private Optional<Login> openSession(String sealed) {
        return sealer.open(SESSION_PURPOSE, sealed)
                .filter(m -> Interaction.epoch(m.get("exp")).isAfter(config.clock().instant()))
                .map(m -> new Login(Interaction.authFromMap(m), Interaction.loginAt(m)))
                .filter(login -> accepts(login.authentication(), login.at()));
    }

    /** Whole milliseconds, which is what cookies and tokens keep. */
    private Instant now() {
        return config.clock().instant().truncatedTo(ChronoUnit.MILLIS);
    }

    private boolean accepts(Authentication authentication, Instant at) {
        return config.users().findBySubject(authentication.subject()).filter(u -> u.acceptsLoginFrom(at)).isPresent();
    }

    /** Whether a step of the current request ended the user's logins, as one that sets a new password does. */
    private boolean changedPassword(Authentication authentication, Instant started) {
        return config.users().findBySubject(authentication.subject())
                .filter(u -> started.equals(u.loginsValidFrom())).isPresent();
    }

    /**
     * @param at when the request began in which the user logged in; compared with {@link User#loginsValidFrom()}
     */
    private record Login(Authentication authentication, Instant at) {
    }

    private String sealSession(Authentication authentication, Instant at) {
        Map<String, Object> m = Interaction.authToMap(authentication);
        Interaction.putLoginAt(m, at);
        m.put("exp", config.clock().instant().plus(config.sessionTtl()).getEpochSecond());
        return sealer.seal(SESSION_PURPOSE, m);
    }

    private Optional<Interaction> openInteraction(BrowserState browser) {
        return sealer.open(Interaction.PURPOSE, browser.interaction()).map(Interaction::fromMap)
                .filter(i -> i.expiresAt().isAfter(config.clock().instant()));
    }

    private String seal(Interaction from, Set<String> completed, Map<String, Map<String, String>> states,
                        String pendingStep, Authentication authentication, Instant at,
                        AuthorizationRequest request) {
        String sealed = sealer.seal(Interaction.PURPOSE, new Interaction(from.csrf(), from.expiresAt(), from.params(),
                completed, states, pendingStep, authentication, at).toMap());
        if (sealed.length() > MAX_SEALED_LENGTH) {
            throw new AuthorizeException(OAuthError.INVALID_REQUEST, "the request is too large",
                    request.redirectUri(), request.state());
        }
        return sealed;
    }

    private RequestParser.Parsed reparse(Interaction interaction) {
        return parser.parse(interaction.params(), Set.of());
    }

    private AuthorizeResult guarded(BrowserState browser, Supplier<AuthorizeResult> action) {
        BrowserState done = new BrowserState(browser.session(), null);
        try {
            return action.get();
        } catch (AuthorizeException e) {
            if (e.redirectUri != null) {
                return redirectError(e.error, e.getMessage(), e.redirectUri, e.state, done);
            }
            return failure(e.error, e.getMessage(), done);
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "unexpected error handling authorization request", e);
            return failure(OAuthError.SERVER_ERROR, "internal error", done);
        }
    }

    private AuthorizeResult redirectError(OAuthError error, String description, String redirectUri, String state,
                                          BrowserState browser) {
        Map<String, String> response = new LinkedHashMap<>();
        response.put("error", error.code());
        response.put("error_description", description);
        response.put("state", state);
        response.put("iss", config.issuer().toString());
        return new AuthorizeResult.Redirect(append(redirectUri, response), browser);
    }

    private static AuthorizeResult failure(OAuthError error, String description, BrowserState browser) {
        return new AuthorizeResult.Failure(new InteractionView("error", null, null, null, null,
                Map.of("description", description), error.code(), List.of()), browser);
    }

    private static AuthorizeException expired() {
        return new AuthorizeException(OAuthError.INVALID_REQUEST,
                "this login has expired; go back to the application and try again", null, null);
    }

    /** Append parameters to a redirect URI, keeping its own query. Null values are left out. */
    static String append(String uri, Map<String, String> params) {
        StringBuilder out = new StringBuilder(uri);
        char separator = uri.indexOf('?') < 0 ? '?' : '&';
        for (Map.Entry<String, String> e : params.entrySet()) {
            if (e.getValue() != null) {
                out.append(separator).append(e.getKey()).append('=')
                        .append(URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8));
                separator = '&';
            }
        }
        return out.toString();
    }
}
