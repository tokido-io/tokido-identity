package io.tokido.identity.federation;

import com.nimbusds.jwt.JWTClaimsSet;
import io.tokido.identity.authn.Authentication;
import io.tokido.identity.authn.AuthnContext;
import io.tokido.identity.authn.AuthnResult;
import io.tokido.identity.authn.AuthnStep;
import io.tokido.identity.authn.LoginOption;
import org.apiguardian.api.API;

import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Offers login through another OpenID Connect provider, with the authorization code flow and PKCE. The response is bound
 * to the browser by {@code state}, to this login by {@code nonce}, and to the provider by the callback URI and, where
 * supported, the {@code iss} parameter (RFC 9207).
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public final class OidcFederationStep implements AuthnStep {

    /** The user or the provider ended the login there. */
    public static final String CANCELLED = "federation_cancelled";
    /** The provider could not be reached or its response was not acceptable; see the log. */
    public static final String FAILED = "federation_failed";
    /** {@link FederatedAccounts} refused the user. */
    public static final String NO_ACCOUNT = "no_account";

    private static final System.Logger LOG = System.getLogger(OidcFederationStep.class.getName());

    private final UpstreamProvider provider;
    private final FederatedAccounts accounts;
    private final UpstreamClient upstream;

    public OidcFederationStep(UpstreamProvider provider, FederatedAccounts accounts) {
        this(provider, accounts, HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER).build());
    }

    /** @param http for a proxy or custom trust; should not follow redirects */
    public OidcFederationStep(UpstreamProvider provider, FederatedAccounts accounts, HttpClient http) {
        this.provider = Objects.requireNonNull(provider, "provider");
        this.accounts = Objects.requireNonNull(accounts, "accounts");
        this.upstream = new UpstreamClient(provider, Objects.requireNonNull(http, "http"));
    }

    @Override
    public String id() {
        return provider.id();
    }

    @Override
    public Optional<LoginOption> loginOption() {
        return Optional.of(new LoginOption(provider.id(), provider.label()));
    }

    @Override
    public AuthnResult authenticate(AuthnContext context) {
        if (context.authentication() != null) {
            return new AuthnResult.Skip();
        }
        try {
            if (id().equals(context.input().get(LoginOption.FIELD))) {
                return start(context);
            }
            if (context.state().containsKey("state")
                    && (context.input().containsKey("state") || context.input().containsKey("error"))) {
                return finish(context);
            }
            return new AuthnResult.Skip();
        } catch (FederationException | ParseException e) {
            LOG.log(System.Logger.Level.WARNING, "login through " + provider.id() + " failed: " + e.getMessage(), e);
            return new AuthnResult.Failed(FAILED);
        }
    }

    private AuthnResult start(AuthnContext context) {
        UpstreamClient.Metadata metadata = upstream.metadata(context.now());
        Map<String, String> secrets = Map.of("state", Values.random(), "nonce", Values.random(),
                "verifier", Values.random(), "started", String.valueOf(context.now().getEpochSecond()));
        Map<String, String> query = new LinkedHashMap<>();
        query.put("response_type", "code");
        query.put("client_id", provider.clientId());
        query.put("redirect_uri", context.callbackUri().toString());
        query.put("scope", String.join(" ", provider.scopes().stream().sorted().toList()));
        query.put("state", secrets.get("state"));
        query.put("nonce", secrets.get("nonce"));
        query.put("code_challenge", Values.sha256(secrets.get("verifier")
                .getBytes(StandardCharsets.US_ASCII)));
        query.put("code_challenge_method", "S256");
        // What our client demands of the login, the other provider has to deliver.
        if (context.request().prompts().contains("login")) {
            query.put("prompt", "login");
            // Makes auth_time mandatory in the ID token, which shows whether the user really logged in again.
            query.put("max_age", "0");
        } else if (context.request().prompts().contains("select_account")) {
            query.put("prompt", "select_account");
        }
        if (context.request().maxAge() != null && !query.containsKey("max_age")) {
            query.put("max_age", String.valueOf(context.request().maxAge().toSeconds()));
        }
        if (context.request().loginHint() != null) {
            query.put("login_hint", context.request().loginHint());
        }
        String endpoint = metadata.authorizationEndpoint().toString();
        return new AuthnResult.Redirect(URI.create(endpoint + (endpoint.indexOf('?') < 0 ? "?" : "&")
                + UpstreamClient.form(query)), secrets);
    }

    private AuthnResult finish(AuthnContext context) throws ParseException {
        Map<String, String> input = context.input();
        if (!Values.equal(context.state().get("state"), input.get("state"))) {
            throw new FederationException("state does not match");
        }
        UpstreamClient.Metadata metadata = upstream.metadata(context.now());
        String iss = input.get("iss");
        if (iss == null ? metadata.issParameter() : !iss.equals(provider.issuer().toString())) {
            throw new FederationException("response comes from another issuer: " + printable(iss));
        }
        if (input.containsKey("error")) {
            if ("access_denied".equals(input.get("error"))) {
                return new AuthnResult.Failed(CANCELLED);
            }
            throw new FederationException("the provider reported " + printable(input.get("error")));
        }
        if (input.get("code") == null) {
            throw new FederationException("response without code");
        }
        UpstreamClient.Tokens tokens = upstream.exchange(metadata, input.get("code"), context.callbackUri(),
                context.state().get("verifier"));
        JWTClaimsSet idToken = upstream.verifyIdToken(metadata, tokens.idToken(), context.state().get("nonce"),
                context.now());
        Instant authTime = authTime(idToken, context);

        Map<String, Object> claims = new HashMap<>(idToken.getClaims());
        claims.putAll(upstream.userInfo(metadata, tokens, idToken.getSubject()));
        claims.values().removeIf(Objects::isNull);
        Optional<String> subject = accounts.resolve(new FederatedIdentity(provider.id(), provider.issuer(),
                idToken.getSubject(), claims, context.now()));
        if (subject.isEmpty()) {
            return new AuthnResult.Failed(NO_ACCOUNT);
        }
        List<String> amr = idToken.getStringListClaim("amr");
        return new AuthnResult.Success(new Authentication(subject.get(), authTime, null,
                amr == null ? Set.of() : Set.copyOf(amr)));
    }

    /** Request values must not be able to forge log lines. */
    private static String printable(String value) {
        return value == null ? null : value.substring(0, Math.min(value.length(), 200)).replaceAll("[^ -~]", "?");
    }

    /** When the user really logged in, which may be long ago if the other provider has a session; now, if it does not say. */
    private static Instant authTime(JWTClaimsSet idToken, AuthnContext context) throws ParseException {
        Duration maxAge = context.request().maxAge();
        Instant claimed = idToken.getDateClaim("auth_time") == null ? null
                : idToken.getDateClaim("auth_time").toInstant();
        if (maxAge != null && (claimed == null
                || claimed.plus(maxAge).plus(UpstreamClient.CLOCK_SKEW).isBefore(context.now()))) {
            throw new FederationException("the login is older than the client allows");
        }
        if (context.request().prompts().contains("login") && (claimed == null || claimed.plus(UpstreamClient.CLOCK_SKEW)
                .isBefore(Instant.ofEpochSecond(Long.parseLong(context.state().get("started")))))) {
            throw new FederationException("the provider did not ask the user to log in again");
        }
        return claimed == null || claimed.isAfter(context.now()) ? context.now() : claimed;
    }
}
