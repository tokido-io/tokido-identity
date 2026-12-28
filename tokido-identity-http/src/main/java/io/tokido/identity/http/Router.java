package io.tokido.identity.http;

import io.tokido.identity.authn.InteractionView;
import io.tokido.identity.engine.IdentityEngine;
import io.tokido.identity.engine.Json;
import io.tokido.identity.engine.authorize.AuthorizationEndpoint;
import io.tokido.identity.engine.authorize.AuthorizeResult;
import io.tokido.identity.engine.authorize.BrowserState;
import io.tokido.identity.engine.grant.TokenResult;
import io.tokido.identity.engine.management.ManagementResult;
import io.tokido.identity.engine.management.TokenManagementEndpoint;
import io.tokido.identity.engine.userinfo.UserInfoResult;
import io.tokido.identity.grant.OAuthError;
import io.tokido.identity.grant.TokenResponse;
import org.apiguardian.api.API;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.BiFunction;
import java.util.function.Supplier;

/**
 * Transport-neutral route table mapping a path to an engine call. The single
 * place routes are defined, so every runtime adapter (Spring now, FaaS later)
 * stays a thin binding shim.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.1.0")
public final class Router {

    private static final String DISCOVERY = "/.well-known/openid-configuration";
    private static final String JWKS = "/jwks";
    private static final String TOKEN = "/token";
    private static final String AUTHORIZE = "/authorize";
    private static final String LOGIN = "/login";
    private static final String LOGIN_CALLBACK = "/login/callback/";
    private static final String END_SESSION = "/end_session";
    private static final String USERINFO = "/userinfo";
    private static final String INTROSPECT = "/introspect";
    private static final String REVOKE = "/revoke";
    /** Called by scripts of browser-based clients. None of these reads a cookie, so any origin may call them. */
    private static final Set<String> CORS = Set.of(DISCOVERY, JWKS, TOKEN, USERINFO, REVOKE);
    private static final String CACHE = "public, max-age=300";
    private static final String NOT_IMPLEMENTED_BODY =
            "{\"error\":\"not_implemented\",\"error_description\":"
            + "\"interactive login is not configured\"}";

    private final IdentityEngine engine;
    private final InteractionRenderer renderer;
    private final AuthorizationEndpoint authorization;
    private final String sessionCookie;
    private final String loginCookie;
    private final String cookieAttributes;

    public Router(IdentityEngine engine) {
        this(engine, new DefaultInteractionRenderer());
    }

    /** @param renderer renders login and error pages */
    public Router(IdentityEngine engine, InteractionRenderer renderer) {
        this.engine = Objects.requireNonNull(engine, "engine");
        this.renderer = Objects.requireNonNull(renderer, "renderer");
        this.authorization = engine.authorization().orElse(null);
        // The __Host- prefix makes browsers insist on Secure, Path=/ and no Domain. A loopback http issuer cannot
        // use Secure cookies in every browser, so local development does without.
        boolean secure = "https".equals(engine.issuer().getScheme());
        String prefix = secure ? "__Host-" : "";
        this.sessionCookie = prefix + "tokido-session";
        this.loginCookie = prefix + "tokido-login";
        this.cookieAttributes = "; Path=/; HttpOnly; SameSite=Lax" + (secure ? "; Secure" : "");
    }

    /** Every path this router serves, for adapters that must register routes up front. */
    public List<String> paths() {
        List<String> paths = new ArrayList<>(List.of(DISCOVERY, JWKS, TOKEN, AUTHORIZE, USERINFO));
        engine.tokenManagement().ifPresent(management -> {
            paths.add(INTROSPECT);
            if (management.supportsRevocation()) {
                paths.add(REVOKE);
            }
        });
        if (authorization != null) {
            paths.add(LOGIN);
            paths.add(END_SESSION);
            authorization.stepIds().forEach(id -> paths.add(LOGIN_CALLBACK + id));
        }
        return paths;
    }

    public HttpResponse route(HttpRequest req) {
        if (!CORS.contains(req.path())) {
            return dispatch(req);
        }
        if ("OPTIONS".equals(req.method())) {
            return new HttpResponse(HttpStatus.NO_CONTENT, "", Map.of(
                    "Access-Control-Allow-Origin", "*",
                    "Access-Control-Allow-Methods", "GET, POST",
                    "Access-Control-Allow-Headers", "Authorization, Content-Type",
                    "Access-Control-Max-Age", "3600"));
        }
        HttpResponse response = dispatch(req);
        Map<String, String> headers = new LinkedHashMap<>(response.headers());
        headers.put("Access-Control-Allow-Origin", "*");
        headers.put("Access-Control-Expose-Headers", "WWW-Authenticate");
        return new HttpResponse(response.status(), response.body(), headers, response.setCookies());
    }

    private HttpResponse dispatch(HttpRequest req) {
        String path = req.path();
        if (DISCOVERY.equals(path)) {
            return getOnly(req, engine::discoveryJson);
        }
        if (JWKS.equals(path)) {
            return getOnly(req, engine::jwksJson);
        }
        if (TOKEN.equals(path)) {
            return token(req);
        }
        TokenManagementEndpoint management = engine.tokenManagement().orElse(null);
        if (management != null && INTROSPECT.equals(path)) {
            return clientPost(req, management::introspect);
        }
        if (management != null && management.supportsRevocation() && REVOKE.equals(path)) {
            return clientPost(req, management::revoke);
        }
        if (authorization != null) {
            BrowserState browser = new BrowserState(req.cookies().get(sessionCookie), req.cookies().get(loginCookie));
            boolean get = "GET".equals(req.method());
            boolean post = "POST".equals(req.method());
            switch (path) {
                case AUTHORIZE -> {
                    return !get && !post ? methodNotAllowed("GET, POST") : respond(authorization.authorize(
                            get ? req.queryParams() : req.formParams(), req.duplicateParameters(), browser), browser);
                }
                case LOGIN -> {
                    return !get && !post ? methodNotAllowed("GET, POST") : respond(
                            get ? authorization.resume(browser) : authorization.submit(req.formParams(), browser),
                            browser);
                }
                case END_SESSION -> {
                    return !get && !post ? methodNotAllowed("GET, POST") : respond(authorization.logout(
                            get ? req.queryParams() : req.formParams(), req.duplicateParameters(), post, browser),
                            browser);
                }
                case USERINFO -> {
                    return !get && !post ? methodNotAllowed("GET, POST") : userInfo(req);
                }
                default -> { }
            }
            if (path.startsWith(LOGIN_CALLBACK)
                    && authorization.stepIds().contains(path.substring(LOGIN_CALLBACK.length()))) {
                return !get ? methodNotAllowed("GET") : respond(authorization.callback(
                        path.substring(LOGIN_CALLBACK.length()), req.queryParams(), browser), browser);
            }
        }
        if (AUTHORIZE.equals(path) || USERINFO.equals(path)) {
            return HttpResponse.json(HttpStatus.NOT_IMPLEMENTED, NOT_IMPLEMENTED_BODY, "no-store");
        }
        return HttpResponse.json(HttpStatus.NOT_FOUND,
                "{\"error\":\"not_found\"}", "no-store");
    }

    private HttpResponse token(HttpRequest req) {
        if (!"POST".equals(req.method())) {
            Map<String, String> headers = tokenHeaders();
            headers.put("Allow", "POST");
            return new HttpResponse(HttpStatus.METHOD_NOT_ALLOWED, "{\"error\":\"method_not_allowed\"}", headers);
        }
        if (!req.duplicateParameters().isEmpty()) {
            return error(new TokenResult.Error(OAuthError.INVALID_REQUEST, "a parameter is repeated", false));
        }
        TokenResult result = engine.token(req.header("Authorization").orElse(null), req.formParams());
        return switch (result) {
            case TokenResult.Success success -> success(success.response());
            case TokenResult.Error error -> error(error);
        };
    }

    private static HttpResponse clientPost(HttpRequest req,
                                           BiFunction<String, Map<String, String>, ManagementResult> action) {
        if (!"POST".equals(req.method())) {
            return methodNotAllowed("POST");
        }
        if (!req.duplicateParameters().isEmpty()) {
            return error(new TokenResult.Error(OAuthError.INVALID_REQUEST, "a parameter is repeated", false));
        }
        return switch (action.apply(req.header("Authorization").orElse(null), req.formParams())) {
            case ManagementResult.Success success ->
                    new HttpResponse(HttpStatus.OK, Json.write(success.body()), tokenHeaders());
            case ManagementResult.Failure failure -> error(failure.error());
        };
    }

    /** Bearer token from the header or, for a form POST, the body (RFC 6750 §2.1, §2.2); never from the URL. */
    private HttpResponse userInfo(HttpRequest req) {
        String header = req.header("Authorization").filter(h -> h.regionMatches(true, 0, "Bearer ", 0, 7))
                .map(h -> h.substring(7).trim()).orElse(null);
        String form = req.formParam("access_token");
        if (header != null && form != null || req.duplicateParameters().contains("access_token")) {
            return bearerError(HttpStatus.BAD_REQUEST, OAuthError.INVALID_REQUEST, "more than one access token");
        }
        if (header == null && form == null) {
            Map<String, String> headers = tokenHeaders();
            headers.put("WWW-Authenticate", "Bearer");
            return new HttpResponse(HttpStatus.UNAUTHORIZED, "", headers);
        }
        return switch (engine.userInfo(header != null ? header : form)) {
            case UserInfoResult.Success success ->
                    new HttpResponse(HttpStatus.OK, Json.write(success.claims()), tokenHeaders());
            case UserInfoResult.Error error -> bearerError(error.error() == OAuthError.INSUFFICIENT_SCOPE
                    ? HttpStatus.FORBIDDEN : HttpStatus.UNAUTHORIZED, error.error(), error.description());
        };
    }

    private static HttpResponse bearerError(HttpStatus status, OAuthError error, String description) {
        Map<String, String> headers = tokenHeaders();
        headers.put("WWW-Authenticate", "Bearer error=\"" + error.code() + "\", error_description=\"" + description
                + "\"" + (error == OAuthError.INSUFFICIENT_SCOPE ? ", scope=\"openid\"" : ""));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", error.code());
        body.put("error_description", description);
        return new HttpResponse(status, Json.write(body), headers);
    }

    private HttpResponse respond(AuthorizeResult result, BrowserState before) {
        List<String> cookies = new ArrayList<>();
        addCookie(cookies, sessionCookie, before.session(), result.browser().session());
        addCookie(cookies, loginCookie, before.interaction(), result.browser().interaction());
        return switch (result) {
            case AuthorizeResult.Redirect redirect -> new HttpResponse(HttpStatus.SEE_OTHER, "",
                    Map.of("Location", redirect.location(), "Cache-Control", "no-store",
                            "Referrer-Policy", "no-referrer"), cookies);
            case AuthorizeResult.Page page -> page(HttpStatus.OK, page.view(), cookies);
            case AuthorizeResult.Failure failure -> page("server_error".equals(failure.view().error())
                    ? HttpStatus.SERVER_ERROR : HttpStatus.BAD_REQUEST, failure.view(), cookies);
        };
    }

    private HttpResponse page(HttpStatus status, InteractionView view, List<String> cookies) {
        return new HttpResponse(status, renderer.render(view), Map.of(
                "Content-Type", MediaType.TEXT_HTML,
                "Cache-Control", "no-store",
                "Content-Security-Policy", renderer.contentSecurityPolicy(),
                "X-Frame-Options", "DENY",
                "X-Content-Type-Options", "nosniff",
                "Referrer-Policy", "no-referrer"), cookies);
    }

    /** Session cookies: the browser drops them when it closes; the sealed value carries the real expiry. */
    private void addCookie(List<String> cookies, String name, String before, String after) {
        if (after != null && !after.equals(before)) {
            cookies.add(name + "=" + after + cookieAttributes);
        } else if (after == null && before != null) {
            cookies.add(name + "=; Max-Age=0" + cookieAttributes);
        }
    }

    private static HttpResponse methodNotAllowed(String allow) {
        return new HttpResponse(HttpStatus.METHOD_NOT_ALLOWED, "{\"error\":\"method_not_allowed\"}", Map.of(
                "Content-Type", MediaType.APPLICATION_JSON, "Cache-Control", "no-store", "Allow", allow));
    }

    private static HttpResponse success(TokenResponse response) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("access_token", response.accessToken());
        body.put("token_type", response.tokenType());
        body.put("expires_in", response.expiresIn().toSeconds());
        body.put("scope", String.join(" ", new TreeSet<>(response.scope())));
        if (response.idToken() != null) {
            body.put("id_token", response.idToken());
        }
        if (response.refreshToken() != null) {
            body.put("refresh_token", response.refreshToken());
        }
        return new HttpResponse(HttpStatus.OK, Json.write(body), tokenHeaders());
    }

    private static HttpResponse error(TokenResult.Error error) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", error.error().code());
        if (error.description() != null && !error.description().isBlank()) {
            body.put("error_description", error.description());
        }
        Map<String, String> headers = tokenHeaders();
        HttpStatus status = statusFor(error);
        if (error.error() == OAuthError.INVALID_CLIENT && error.basicChallenge()) {
            headers.put("WWW-Authenticate", "Basic");
        }
        return new HttpResponse(status, Json.write(body), headers);
    }

    private static HttpStatus statusFor(TokenResult.Error error) {
        return switch (error.error()) {
            case INVALID_CLIENT -> error.basicChallenge() ? HttpStatus.UNAUTHORIZED : HttpStatus.BAD_REQUEST;
            case SERVER_ERROR -> HttpStatus.SERVER_ERROR;
            default -> HttpStatus.BAD_REQUEST;
        };
    }

    /** Token responses must never be cached (RFC 6749 §5.1). */
    private static Map<String, String> tokenHeaders() {
        Map<String, String> h = new LinkedHashMap<>();
        h.put("Content-Type", MediaType.APPLICATION_JSON);
        h.put("Cache-Control", "no-store");
        h.put("Pragma", "no-cache");
        return h;
    }

    private static HttpResponse getOnly(HttpRequest req, Supplier<String> body) {
        if ("GET".equals(req.method())) {
            return HttpResponse.json(HttpStatus.OK, body.get(), CACHE);
        }
        return methodNotAllowed("GET");
    }
}
