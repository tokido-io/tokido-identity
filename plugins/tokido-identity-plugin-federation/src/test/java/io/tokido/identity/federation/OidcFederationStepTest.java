package io.tokido.identity.federation;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import io.tokido.identity.authn.Authentication;
import io.tokido.identity.authn.AuthnContext;
import io.tokido.identity.authn.AuthnResult;
import io.tokido.identity.authn.AuthorizationRequest;
import io.tokido.identity.authn.LoginOption;
import io.tokido.identity.client.RegisteredClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class OidcFederationStepTest {

    private static final Instant NOW = Instant.parse("2026-06-26T00:00:00Z");
    private static final URI CALLBACK = URI.create("https://idp.example.com/login/callback/up");
    private static final RSAKey KEY = key("k1");

    private HttpServer server;
    private String issuer;
    private final Map<String, Object> metadata = new HashMap<>();
    private final Map<String, Object> userInfo = new HashMap<>(Map.of("sub", "u1", "email", "u1@example.com"));
    private final Map<String, Object> idToken = new HashMap<>();
    private Map<String, String> tokenRequest;
    private String tokenAuthorization;
    private RSAKey signingKey = KEY;
    private JWSSigner signer;
    private JWSAlgorithm algorithm = JWSAlgorithm.RS256;
    private List<RSAKey> published = List.of(KEY);
    private int keyRequests;
    private int tokenStatus = 200;
    private FederatedIdentity seen;
    private String secret = "s3 cret";
    private AuthorizationRequest request = request(Set.of(), null, null);
    private Instant now = NOW;
    private OidcFederationStep step;

    private static RSAKey key(String kid) {
        try {
            return new RSAKeyGenerator(2048).keyID(kid).generate();
        } catch (com.nimbusds.jose.JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static AuthorizationRequest request(Set<String> prompts, Duration maxAge, String loginHint) {
        return new AuthorizationRequest("c", "https://app/cb", Set.of("openid"), null, null, null, prompts, maxAge,
                loginHint, List.of(), List.of());
    }

    @BeforeEach
    void startProvider() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        issuer = "http://127.0.0.1:" + server.getAddress().getPort();
        metadata.putAll(Map.of("issuer", issuer, "authorization_endpoint", issuer + "/authorize?tenant=1",
                "token_endpoint", issuer + "/token", "jwks_uri", issuer + "/jwks",
                "userinfo_endpoint", issuer + "/userinfo"));
        respond("/.well-known/openid-configuration", () -> JSONObjectUtils.toJSONString(metadata));
        respond("/jwks", () -> {
            keyRequests++;
            return new JWKSet(List.copyOf(published)).toString();
        });
        respond("/userinfo", () -> JSONObjectUtils.toJSONString(userInfo));
        server.createContext("/token", exchange -> {
            tokenAuthorization = exchange.getRequestHeaders().getFirst("Authorization");
            tokenRequest = parse(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] body = JSONObjectUtils.toJSONString(Map.of("id_token", sign(), "access_token", "at"))
                    .getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(tokenStatus, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        idToken.putAll(Map.of("iss", issuer, "aud", "us", "sub", "u1", "name", "User One",
                "exp", Date.from(NOW.plusSeconds(300)), "iat", Date.from(NOW)));
        step = step();
    }

    @AfterEach
    void stopProvider() {
        server.stop(0);
    }

    private OidcFederationStep step() {
        return new OidcFederationStep(new UpstreamProvider("up", "Sign in with Up", URI.create(issuer), "us", secret),
                identity -> {
                    seen = identity;
                    return "blocked".equals(identity.subject()) ? Optional.empty() : Optional.of("local-1");
                });
    }

    private void respond(String path, java.util.function.Supplier<String> body) {
        server.createContext(path, exchange -> {
            byte[] bytes = body.get().getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
    }

    private String sign() {
        try {
            JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder();
            idToken.forEach(claims::claim);
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(algorithm).keyID(signingKey.getKeyID()).build(),
                    claims.build());
            jwt.sign(signer != null ? signer : new RSASSASigner(signingKey));
            return jwt.serialize();
        } catch (com.nimbusds.jose.JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Map<String, String> parse(String form) {
        Map<String, String> result = new HashMap<>();
        for (String pair : form.split("&")) {
            String[] kv = pair.split("=", 2);
            result.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8),
                    URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
        }
        return result;
    }

    private AuthnResult run(Map<String, String> input, Map<String, String> state, Authentication authentication) {
        return step.authenticate(new AuthnContext(request, RegisteredClient.builder("c").build(), input, state,
                authentication, CALLBACK, now));
    }

    private AuthnResult.Redirect start() {
        return (AuthnResult.Redirect) run(Map.of(LoginOption.FIELD, "up"), Map.of(), null);
    }

    /** A whole login; {@code changes} replace callback parameters. */
    private AuthnResult login(String... changes) {
        AuthnResult.Redirect redirect = start();
        idToken.putIfAbsent("nonce", redirect.state().get("nonce"));
        Map<String, String> callback = new HashMap<>(Map.of("code", "c0de", "state", redirect.state().get("state")));
        for (int i = 0; i < changes.length; i += 2) {
            if (changes[i + 1] == null) {
                callback.remove(changes[i]);
            } else {
                callback.put(changes[i], changes[i + 1]);
            }
        }
        AuthnResult result = run(callback, redirect.state(), null);
        idToken.remove("nonce");
        return result;
    }

    private static final AuthnResult FAILED = new AuthnResult.Failed("federation_failed");

    @Test
    void full_login() {
        AuthnResult.Redirect redirect = start();
        assertThat(redirect.location().toString()).startsWith(issuer + "/authorize?tenant=1&");
        Map<String, String> query = parse(redirect.location().getRawQuery());
        assertThat(query).containsEntry("client_id", "us").containsEntry("redirect_uri", CALLBACK.toString())
                .containsEntry("scope", "email openid profile").containsEntry("code_challenge_method", "S256")
                .doesNotContainKeys("prompt", "max_age", "login_hint");

        idToken.put("amr", List.of("pwd", "otp"));
        idToken.put("auth_time", Date.from(NOW.minusSeconds(600)));
        assertThat(login()).isEqualTo(new AuthnResult.Success(new Authentication("local-1", NOW.minusSeconds(600),
                null, Set.of("pwd", "otp"))));
        assertThat(tokenRequest).containsEntry("code", "c0de").containsEntry("redirect_uri", CALLBACK.toString())
                .containsKey("code_verifier").doesNotContainKey("client_secret");
        assertThat(tokenAuthorization).isEqualTo("Basic dXM6czMrY3JldA==");
        assertThat(seen.subject()).isEqualTo("u1");
        assertThat(seen.claims()).containsEntry("name", "User One").containsEntry("email", "u1@example.com");
    }

    @Test
    void secret_goes_into_the_form_where_basic_is_not_supported_and_public_clients_have_none() {
        metadata.put("token_endpoint_auth_methods_supported", List.of("client_secret_post"));
        assertThat(login()).isInstanceOf(AuthnResult.Success.class);
        assertThat(tokenRequest).containsEntry("client_secret", "s3 cret").containsEntry("client_id", "us");
        secret = null;
        step = step();
        assertThat(login()).isInstanceOf(AuthnResult.Success.class);
        assertThat(tokenRequest).containsEntry("client_id", "us").doesNotContainKey("client_secret");
        assertThat(tokenAuthorization).isNull();
    }

    @Test
    void a_withdrawn_key_is_not_trusted_for_long() {
        assertThat(login()).isInstanceOf(AuthnResult.Success.class);
        published = List.of(key("k2"));
        now = NOW.plus(Duration.ofHours(13));
        idToken.put("exp", Date.from(now.plusSeconds(300)));
        assertThat(login()).isEqualTo(FAILED);
    }

    @Test
    void failed_discovery_is_not_repeated_at_once_and_old_metadata_bridges_it() {
        String right = issuer;
        metadata.put("issuer", "https://wrong.example");
        assertThat(run(Map.of(LoginOption.FIELD, "up"), Map.of(), null)).isEqualTo(FAILED);
        metadata.put("issuer", right);
        assertThat(run(Map.of(LoginOption.FIELD, "up"), Map.of(), null)).isEqualTo(FAILED);
        now = NOW.plus(UpstreamClient.RETRY_AFTER);
        assertThat(start().location().toString()).startsWith(issuer);

        metadata.put("issuer", "https://wrong.example");
        now = NOW.plus(Duration.ofHours(13));
        assertThat(start().location().toString()).startsWith(issuer);
        now = now.plusSeconds(1);
        assertThat(start().location().toString()).startsWith(issuer);
    }

    @Test
    void does_nothing_unless_chosen() {
        assertThat(run(Map.of(), Map.of(), null)).isInstanceOf(AuthnResult.Skip.class);
        assertThat(run(Map.of("username", "a"), Map.of("state", "s"), null)).isInstanceOf(AuthnResult.Skip.class);
        assertThat(run(Map.of(LoginOption.FIELD, "up"), Map.of(), new Authentication("x", NOW, null, Set.of())))
                .isInstanceOf(AuthnResult.Skip.class);
        assertThat(step.loginOption()).contains(new LoginOption("up", "Sign in with Up"));
    }

    @Test
    void demands_of_the_client_are_passed_on_and_enforced() {
        request = request(Set.of("login"), Duration.ofMinutes(5), "bob");
        assertThat(parse(start().location().getRawQuery())).containsEntry("prompt", "login")
                .containsEntry("max_age", "0").containsEntry("login_hint", "bob");
        assertThat(login()).isEqualTo(FAILED); // no auth_time
        idToken.put("auth_time", Date.from(NOW.minusSeconds(100))); // an old session was used in spite of prompt=login
        assertThat(login()).isEqualTo(FAILED);
        idToken.put("auth_time", Date.from(NOW));
        assertThat(login()).isInstanceOf(AuthnResult.Success.class);

        request = request(Set.of(), Duration.ofMinutes(5), null);
        assertThat(parse(start().location().getRawQuery())).containsEntry("max_age", "300").doesNotContainKey("prompt");
        idToken.put("auth_time", Date.from(NOW.minusSeconds(3600)));
        assertThat(login()).isEqualTo(FAILED);
        idToken.put("auth_time", Date.from(NOW.minusSeconds(100)));
        assertThat(login()).isInstanceOf(AuthnResult.Success.class);
        request = request(Set.of("select_account"), null, null);
        assertThat(parse(start().location().getRawQuery())).containsEntry("prompt", "select_account");
    }

    @Test
    void forged_and_mixed_up_responses_are_refused() {
        assertThat(login("state", "other")).isEqualTo(FAILED);
        assertThat(login("state", null, "error", "access_denied")).isEqualTo(FAILED);
        assertThat(login("iss", "https://evil.example.com")).isEqualTo(FAILED);
        assertThat(login("code", null)).isEqualTo(FAILED);
        assertThat(tokenRequest).isNull();
        assertThat(login("iss", issuer)).isInstanceOf(AuthnResult.Success.class);

        metadata.put("authorization_response_iss_parameter_supported", true);
        step = step();
        assertThat(login()).isEqualTo(FAILED);
    }

    @Test
    void errors_of_the_provider_and_refused_users() {
        assertThat(login("error", "access_denied")).isEqualTo(new AuthnResult.Failed("federation_cancelled"));
        assertThat(login("error", "server_error")).isEqualTo(FAILED);
        idToken.put("sub", "blocked");
        userInfo.put("sub", "blocked");
        assertThat(login()).isEqualTo(new AuthnResult.Failed("no_account"));
        tokenStatus = 400;
        assertThat(login()).isEqualTo(FAILED);
    }

    @ParameterizedTest
    @ValueSource(strings = {"iss", "aud", "azp", "exp", "iat", "nonce", "sub", "aud-list", "userinfo"})
    void bad_id_tokens_are_refused(String defect) {
        switch (defect) {
            case "exp" -> idToken.put("exp", Date.from(NOW.minusSeconds(61)));
            case "iat" -> idToken.put("iat", Date.from(NOW.plusSeconds(3600)));
            case "aud-list" -> idToken.put("aud", List.of("us", "them"));
            case "userinfo" -> userInfo.put("sub", "u2");
            case "sub" -> idToken.remove("sub");
            default -> idToken.put(defect, "wrong");
        }
        assertThat(login()).isEqualTo(FAILED);
        assertThat(seen).isNull();
    }

    @Test
    void signature_must_come_from_a_published_key() throws Exception {
        signingKey = key("k2");
        assertThat(login()).isEqualTo(FAILED);

        // Key confusion: HMAC with the public key as secret.
        signingKey = KEY;
        algorithm = JWSAlgorithm.HS256;
        signer = new MACSigner(KEY.toRSAPublicKey().getEncoded());
        assertThat(login()).isEqualTo(FAILED);
    }

    @Test
    void key_rotation_is_followed_without_hammering_the_provider() {
        assertThat(login()).isInstanceOf(AuthnResult.Success.class);
        assertThat(login()).isInstanceOf(AuthnResult.Success.class);
        assertThat(keyRequests).isEqualTo(1);

        RSAKey next = key("k2");
        published = List.of(KEY, next);
        signingKey = next;
        assertThat(login()).isEqualTo(FAILED);
        assertThat(keyRequests).isEqualTo(1);
        now = NOW.plusSeconds(60);
        assertThat(login()).isInstanceOf(AuthnResult.Success.class);
        assertThat(keyRequests).isEqualTo(2);
    }

    @Test
    void unusable_metadata_fails_the_login_not_the_application() {
        for (Map<String, Object> change : List.<Map<String, Object>>of(Map.of("issuer", "https://other.example.com"),
                Map.of("token_endpoint", "http://up.example.com/token"), Map.of("jwks_uri", 1))) {
            Map<String, Object> before = Map.copyOf(metadata);
            metadata.putAll(change);
            assertThat(run(Map.of(LoginOption.FIELD, "up"), Map.of(), null)).isEqualTo(FAILED);
            metadata.putAll(before);
        }
        server.stop(0);
        assertThat(run(Map.of(LoginOption.FIELD, "up"), Map.of(), null)).isEqualTo(FAILED);
    }

    @Test
    void oversized_responses_are_refused() {
        metadata.put("padding", "x".repeat(1 << 20));
        assertThat(run(Map.of(LoginOption.FIELD, "up"), Map.of(), null)).isEqualTo(FAILED);
    }

    @Test
    void provider_settings_are_validated_and_hide_the_secret() {
        assertThatIllegalArgumentException().isThrownBy(() -> new UpstreamProvider("up", "Up",
                URI.create("http://up.example.com"), "us", null));
        assertThat(new UpstreamProvider("up", "Up", URI.create("https://up.example.com"), "us", "hush").toString())
                .doesNotContain("hush");
    }
}
