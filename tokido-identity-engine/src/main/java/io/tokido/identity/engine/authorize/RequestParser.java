package io.tokido.identity.engine.authorize;

import io.tokido.identity.authn.AuthorizationRequest;
import io.tokido.identity.claims.ClaimsRequest;
import io.tokido.identity.client.ClientStore;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.engine.Json;
import io.tokido.identity.engine.userinfo.ScopeClaims;
import io.tokido.identity.grant.OAuthError;

import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Validates authorization request parameters. The client and redirect URI are checked first; until both are known
 * good, errors must not be sent to the redirect URI (RFC 6749 §4.1.2.1).
 */
final class RequestParser {

    /** @param subject the only user the client accepts, requested as the ID token's {@code sub}; or null */
    record Parsed(AuthorizationRequest request, RegisteredClient client, String subject) {
    }

    /** base64url SHA-256 without padding. */
    private static final Pattern S256_CHALLENGE = Pattern.compile("[A-Za-z0-9_-]{43}");
    private static final Pattern LOOPBACK_WITH_PORT =
            Pattern.compile("^(http://(?:127\\.0\\.0\\.1|\\[::1])):\\d{1,5}(/.*)?$");
    private static final Set<String> PROMPTS = Set.of("none", "login", "consent", "select_account");

    private final ClientStore clients;

    private final ScopeClaims scopeClaims;

    RequestParser(ClientStore clients, ScopeClaims scopeClaims) {
        this.scopeClaims = Objects.requireNonNull(scopeClaims, "scopeClaims");
        this.clients = Objects.requireNonNull(clients, "clients");
    }

    Parsed parse(Map<String, String> params, Set<String> duplicates) {
        if (duplicates.contains("client_id") || duplicates.contains("redirect_uri")) {
            throw page("client_id and redirect_uri must not be repeated");
        }
        String clientId = params.get("client_id");
        if (clientId == null || clientId.isBlank()) {
            throw page("missing client_id");
        }
        RegisteredClient client = clients.findById(clientId).orElseThrow(() -> page("unknown client_id"));
        String redirectUri = params.get("redirect_uri");
        if (redirectUri == null || redirectUri.isBlank()) {
            throw page("missing redirect_uri");
        }
        if (!isRegistered(client, redirectUri)) {
            throw page("redirect_uri is not registered for this client");
        }

        // From here on it is safe to report errors to the client.
        String state = duplicates.contains("state") ? null : params.get("state");
        if (!duplicates.isEmpty()) {
            throw new AuthorizeException(OAuthError.INVALID_REQUEST, "a parameter is repeated", redirectUri, state);
        }
        Checks check = new Checks(redirectUri, state);
        check.that(!params.containsKey("request"), OAuthError.REQUEST_NOT_SUPPORTED, "request is not supported");
        check.that(!params.containsKey("request_uri"), OAuthError.REQUEST_URI_NOT_SUPPORTED,
                "request_uri is not supported");
        check.that(!params.containsKey("registration"), OAuthError.REGISTRATION_NOT_SUPPORTED,
                "registration is not supported");

        String responseType = params.get("response_type");
        check.that(responseType != null && !responseType.isBlank(), OAuthError.INVALID_REQUEST,
                "missing response_type");
        check.that("code".equals(responseType), OAuthError.UNSUPPORTED_RESPONSE_TYPE,
                "only response_type=code is supported");
        String responseMode = params.get("response_mode");
        check.that(responseMode == null || "query".equals(responseMode), OAuthError.INVALID_REQUEST,
                "only response_mode=query is supported");
        check.that(client.allowedGrantTypes().contains("authorization_code"), OAuthError.UNAUTHORIZED_CLIENT,
                "client is not permitted to use the authorization code grant");

        Set<String> scopes = new LinkedHashSet<>(words(params.get("scope")));
        check.that(!scopes.isEmpty(), OAuthError.INVALID_SCOPE, "missing scope");
        check.that(client.allowedScopes().containsAll(scopes), OAuthError.INVALID_SCOPE,
                "a requested scope is not allowed for this client");

        String challenge = params.get("code_challenge");
        String method = params.get("code_challenge_method");
        if (challenge == null) {
            check.that(method == null, OAuthError.INVALID_REQUEST, "code_challenge_method without code_challenge");
            check.that(!client.requirePkce(), OAuthError.INVALID_REQUEST, "code_challenge is required (PKCE, S256)");
        } else {
            // An omitted method means "plain" (RFC 7636 §4.3), which is not supported.
            check.that("S256".equals(method), OAuthError.INVALID_REQUEST, "code_challenge_method must be S256");
            check.that(S256_CHALLENGE.matcher(challenge).matches(), OAuthError.INVALID_REQUEST,
                    "code_challenge is malformed");
        }

        Set<String> prompts = new LinkedHashSet<>(words(params.get("prompt")));
        check.that(PROMPTS.containsAll(prompts), OAuthError.INVALID_REQUEST, "unknown prompt value");
        check.that(!prompts.contains("none") || prompts.size() == 1, OAuthError.INVALID_REQUEST,
                "prompt=none must not be combined with other values");

        // Without openid this is a plain OAuth request, in which the parameter has no meaning.
        Map<String, Object> claims = scopes.contains("openid") ? claims(params.get("claims"), check) : Map.of();
        Map<String, Object> idToken = object(claims.get("id_token"), check);
        Set<String> acrValues = new LinkedHashSet<>(words(params.get("acr_values")));
        Map<String, Object> acr = object(idToken.get("acr"), check);
        List<String> acrRequested = values(acr, check);
        boolean acrRequired = Boolean.TRUE.equals(acr.get("essential")) && !acrRequested.isEmpty();
        if (acrRequired) {
            acrValues.clear(); // the login must reach one of these; mere wishes do not count
        }
        acrValues.addAll(acrRequested);
        List<String> subject = values(object(idToken.get("sub"), check), check);
        check.that(subject.size() <= 1, OAuthError.INVALID_REQUEST, "sub must be requested with a single value");
        ClaimsRequest requested = scopeClaims.allowed(
                new ClaimsRequest(object(claims.get("userinfo"), check).keySet(), idToken.keySet()), client);

        return new Parsed(new AuthorizationRequest(clientId, redirectUri, scopes, state, params.get("nonce"),
                challenge, prompts, maxAge(params.get("max_age"), check), params.get("login_hint"),
                List.copyOf(acrValues), words(params.get("ui_locales")), acrRequired, requested), client,
                subject.isEmpty() ? null : subject.getFirst());
    }

    private static Map<String, Object> claims(String json, Checks check) {
        if (json == null || json.isBlank()) {
            return Map.of();
        }
        try {
            return Json.parse(json);
        } catch (IllegalArgumentException e) {
            check.that(false, OAuthError.INVALID_REQUEST, "claims must be a JSON object");
            return Map.of();
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> object(Object value, Checks check) {
        check.that(value == null || value instanceof Map, OAuthError.INVALID_REQUEST, "claims is malformed");
        return value == null ? Map.of() : (Map<String, Object>) value;
    }

    /**
     * The {@code value} or {@code values} member of an individual claim request (OpenID Connect Core §5.5.1). A
     * malformed demand is an error: ignoring it would let the client believe that it was met.
     */
    private static List<String> values(Map<String, Object> claim, Checks check) {
        Object value = claim.get("value");
        Object values = claim.get("values");
        Object essential = claim.get("essential");
        // An explicit null is what a client sends whose expected value is unset; that is not "any value".
        boolean unset = value == null && claim.containsKey("value") || values == null && claim.containsKey("values");
        check.that(!unset && (value == null || value instanceof String) && (essential == null || essential instanceof Boolean)
                && (values == null || value == null && values instanceof List<?> list && !list.isEmpty()
                        && list.stream().allMatch(String.class::isInstance)),
                OAuthError.INVALID_REQUEST, "claims is malformed");
        if (value != null) {
            return List.of((String) value);
        }
        return values == null ? List.of() : ((List<?>) values).stream().map(String.class::cast).distinct().toList();
    }

    private static Duration maxAge(String value, Checks check) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        check.that(value.matches("\\d{1,9}"), OAuthError.INVALID_REQUEST, "max_age must be a non-negative number");
        return Duration.ofSeconds(Long.parseLong(value));
    }

    /**
     * Exact string match. The one exception is a public (native) client's loopback IP redirect, where the port is
     * chosen at run time (RFC 8252 §7.3, RFC 9700 §2.1).
     */
    static boolean isRegistered(RegisteredClient client, String redirectUri) {
        if (client.redirectUris().contains(redirectUri)) {
            return true;
        }
        if (!client.isPublic()) {
            return false;
        }
        var candidate = LOOPBACK_WITH_PORT.matcher(redirectUri);
        if (!candidate.matches() || !isUri(redirectUri)) {
            return false;
        }
        String withoutPort = candidate.replaceAll("$1$2");
        return client.redirectUris().stream()
                .map(registered -> LOOPBACK_WITH_PORT.matcher(registered).replaceAll("$1$2"))
                .anyMatch(withoutPort::equals);
    }

    private static boolean isUri(String value) {
        try {
            return URI.create(value).getRawFragment() == null;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static List<String> words(String value) {
        return value == null || value.isBlank() ? List.of() : List.of(value.trim().split(" +"));
    }

    private static AuthorizeException page(String description) {
        return new AuthorizeException(OAuthError.INVALID_REQUEST, description, null, null);
    }

    private record Checks(String redirectUri, String state) {
        void that(boolean ok, OAuthError error, String description) {
            if (!ok) {
                throw new AuthorizeException(error, description, redirectUri, state);
            }
        }
    }
}
