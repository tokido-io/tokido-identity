package io.tokido.identity.http;

import io.tokido.identity.authn.InteractionView;
import io.tokido.identity.authn.LoginOption;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.config.DiscoveryConfig;
import io.tokido.identity.dev.InMemoryClientStore;
import io.tokido.identity.dev.InMemoryEncryptionKeyStore;
import io.tokido.identity.dev.InMemoryGrantStore;
import io.tokido.identity.dev.InMemoryUserStore;
import io.tokido.identity.engine.IdentityEngine;
import io.tokido.identity.engine.authn.Pbkdf2PasswordHasher;
import io.tokido.identity.engine.signing.NimbusTokenSigner;
import io.tokido.identity.engine.util.Hashes;
import io.tokido.identity.test.Fixtures;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.net.URI;
import java.time.Clock;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/** The login routes as a browser sees them: cookies, redirects, headers and pages. */
class RouterLoginTest {

    private static final String VERIFIER = "v".repeat(43);
    private static final Map<String, String> AUTHORIZE = Map.of("client_id", "spa", "redirect_uri",
            "https://app.example.com/cb", "response_type", "code", "scope", "openid", "state", "s",
            "code_challenge", Hashes.sha256(VERIFIER), "code_challenge_method", "S256");

    private final Map<String, String> jar = new HashMap<>();
    private final Router router = router("https://idp.example.com");

    private static Router router(String issuer) {
        Clock clock = Fixtures.fixedClock();
        Pbkdf2PasswordHasher passwords = new Pbkdf2PasswordHasher(1000);
        InMemoryUserStore users = new InMemoryUserStore(passwords);
        users.register("sub-1", "alice", "wonderland", Map.of("email", "alice@example.com", "name", "Alice"));
        InMemoryClientStore clients = new InMemoryClientStore(Fixtures.stubSecretHasher());
        clients.registerHashed(RegisteredClient.builder("spa").clientName("<b>App</b>")
                .redirectUris("https://app.example.com/cb").grantTypes("authorization_code").scopes("openid", "email", "read").build());
        clients.registerHashed(RegisteredClient.builder("api").secretHash("stub:s3cret").build());
        return new Router(IdentityEngine.builder().discoveryConfig(new DiscoveryConfig(URI.create(issuer)))
                .keyStore(Fixtures.singleKeyStore(Fixtures.rsaSigningKey("k"))).clock(clock)
                .tokenSigner(new NimbusTokenSigner()).clientStore(clients).secretHasher(Fixtures.stubSecretHasher())
                .userStore(users).grantStore(new InMemoryGrantStore())
                .encryptionKeyStore(new InMemoryEncryptionKeyStore(clock)).passwordHasher(passwords).build());
    }

    private HttpResponse send(String method, String path, Map<String, String> params) {
        boolean get = "GET".equals(method);
        HttpResponse response = router.route(new HttpRequest(method, path, Map.of(), get ? Map.of() : params,
                get ? params : Map.of(), jar, Set.of()));
        for (String cookie : response.setCookies()) {
            String name = cookie.substring(0, cookie.indexOf('='));
            String value = cookie.substring(name.length() + 1, cookie.indexOf(';'));
            if (value.isEmpty()) {
                jar.remove(name);
            } else {
                jar.put(name, value);
            }
        }
        return response;
    }

    private static String csrf(String html) {
        Matcher m = Pattern.compile("name=\"_csrf\" value=\"([^\"]+)\"").matcher(html);
        assertThat(m.find()).isTrue();
        return m.group(1);
    }

    @Test
    void full_login() {
        HttpResponse start = send("GET", "/authorize", AUTHORIZE);
        assertThat(start.status()).isEqualTo(HttpStatus.SEE_OTHER);
        assertThat(start.headers()).containsEntry("Location", "https://idp.example.com/login")
                .containsEntry("Cache-Control", "no-store");
        assertThat(start.setCookies()).singleElement().asString().startsWith("__Host-tokido-login=")
                .endsWith("; Path=/; HttpOnly; SameSite=Lax; Secure");

        HttpResponse page = send("GET", "/login", Map.of());
        assertThat(page.status()).isEqualTo(HttpStatus.OK);
        assertThat(page.headers()).containsEntry("Content-Type", "text/html;charset=UTF-8")
                .containsEntry("X-Frame-Options", "DENY").containsEntry("Referrer-Policy", "no-referrer");
        assertThat(page.headers().get("Content-Security-Policy")).contains("frame-ancestors 'none'")
                .doesNotContain("form-action", "script-src");
        assertThat(page.body()).contains("&lt;b&gt;App&lt;/b&gt;").doesNotContain("<b>App");

        HttpResponse wrong = send("POST", "/login", Map.of("_csrf", csrf(page.body()), "username", "\"><script>",
                "password", "no"));
        assertThat(wrong.body()).contains("not correct", "value=\"&quot;&gt;&lt;script&gt;\"")
                .doesNotContain("<script>");

        HttpResponse done = send("POST", "/login", Map.of("_csrf", csrf(wrong.body()), "username", "alice",
                "password", "wonderland"));
        assertThat(done.headers().get("Location")).startsWith("https://app.example.com/cb?code=");
        assertThat(jar).containsOnlyKeys("__Host-tokido-session");

        String code = done.headers().get("Location").replaceAll(".*code=([^&]+).*", "$1");
        HttpResponse tokens = send("POST", "/token", Map.of("grant_type", "authorization_code", "client_id", "spa",
                "code", code, "redirect_uri", "https://app.example.com/cb", "code_verifier", VERIFIER));
        assertThat(tokens.status()).isEqualTo(HttpStatus.OK);
        assertThat(tokens.body()).contains("\"id_token\":\"ey").doesNotContain("refresh_token");
    }

    /** Log in and return an access token with the given scope. */
    private String accessToken(String scope) {
        Map<String, String> params = new HashMap<>(AUTHORIZE);
        params.put("scope", scope);
        send("GET", "/authorize", params);
        String location = send("POST", "/login", Map.of("_csrf", csrf(send("GET", "/login", Map.of()).body()),
                "username", "alice", "password", "wonderland")).headers().get("Location");
        String body = send("POST", "/token", Map.of("grant_type", "authorization_code", "client_id", "spa",
                "code", location.replaceAll(".*code=([^&]+).*", "$1"), "redirect_uri", "https://app.example.com/cb",
                "code_verifier", VERIFIER)).body();
        return body.replaceAll(".*\"access_token\":\"([^\"]+)\".*", "$1");
    }

    private HttpResponse userInfo(String method, String authorization, Map<String, String> form) {
        return router.route(new HttpRequest(method, "/userinfo",
                authorization == null ? Map.of() : Map.of("authorization", authorization), form));
    }

    @Test
    void userinfo_takes_the_token_from_header_or_body() {
        String token = accessToken("openid email");
        String expected = "{\"sub\":\"sub-1\",\"email\":\"alice@example.com\"}";
        assertThat(userInfo("GET", "Bearer " + token, Map.of()).body()).isEqualTo(expected);
        assertThat(userInfo("POST", "bearer " + token, Map.of()).body()).isEqualTo(expected);
        HttpResponse r = userInfo("POST", null, Map.of("access_token", token));
        assertThat(r.body()).isEqualTo(expected);
        assertThat(r.headers()).containsEntry("Cache-Control", "no-store");
        assertThat(userInfo("PUT", null, Map.of()).status()).isEqualTo(HttpStatus.METHOD_NOT_ALLOWED);
    }

    @Test
    void userinfo_errors_follow_rfc_6750() {
        HttpResponse none = userInfo("GET", "Basic abc", Map.of());
        assertThat(none.status()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(none.headers()).containsEntry("WWW-Authenticate", "Bearer");
        HttpResponse bad = userInfo("GET", "Bearer nope", Map.of());
        assertThat(bad.status()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(bad.headers().get("WWW-Authenticate")).startsWith("Bearer error=\"invalid_token\"");
        assertThat(userInfo("POST", "Bearer a", Map.of("access_token", "a")).status()).isEqualTo(HttpStatus.BAD_REQUEST);
        // A token for another audience is not even ours to judge; without "openid" the default audience is ours.
        HttpResponse scope = userInfo("GET", "Bearer " + accessToken("read"), Map.of());
        assertThat(scope.status()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(scope.headers().get("WWW-Authenticate")).contains("insufficient_scope", "scope=\"openid\"");
    }

    @Test
    void tokens_can_be_introspected_and_revoked() {
        String token = accessToken("openid");
        Map<String, String> ask = Map.of("client_id", "api", "client_secret", "s3cret", "token", token);
        HttpResponse active = send("POST", "/introspect", ask);
        assertThat(active.status()).isEqualTo(HttpStatus.OK);
        assertThat(active.headers()).containsEntry("Cache-Control", "no-store");
        assertThat(active.body()).contains("\"active\":true", "\"sub\":\"sub-1\"");

        assertThat(send("POST", "/revoke", ask).body()).contains("invalid_grant");
        assertThat(send("POST", "/revoke", Map.of("client_id", "spa", "token", token)).status())
                .isEqualTo(HttpStatus.OK);
        assertThat(send("POST", "/introspect", ask).body()).isEqualTo("{\"active\":false}");

        assertThat(send("GET", "/introspect", ask).status()).isEqualTo(HttpStatus.METHOD_NOT_ALLOWED);
        HttpResponse unauthenticated = router.route(new HttpRequest("POST", "/introspect",
                Map.of("authorization", "Basic eDp5"), Map.of("token", token)));
        assertThat(unauthenticated.status()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(router.route(new HttpRequest("POST", "/revoke", Map.of(), Map.of("token", token), Map.of(),
                Map.of(), Set.of("token"))).body()).contains("invalid_request");
    }

    @Test
    void scripts_of_any_origin_may_call_the_cookieless_endpoints_only() {
        for (String path : List.of("/token", "/userinfo", "/revoke", "/jwks", "/.well-known/openid-configuration")) {
            HttpResponse preflight = router.route(new HttpRequest("OPTIONS", path));
            assertThat(preflight.status()).isEqualTo(HttpStatus.NO_CONTENT);
            assertThat(preflight.headers()).containsEntry("Access-Control-Allow-Origin", "*")
                    .doesNotContainKey("Access-Control-Allow-Credentials");
            assertThat(router.route(new HttpRequest("GET", path)).headers())
                    .containsEntry("Access-Control-Allow-Origin", "*");
        }
        for (String path : List.of("/authorize", "/login", "/introspect")) {
            assertThat(router.route(new HttpRequest("GET", path)).headers())
                    .doesNotContainKey("Access-Control-Allow-Origin");
        }
    }

    @Test
    void authorize_accepts_a_form_post() {
        assertThat(send("POST", "/authorize", AUTHORIZE).status()).isEqualTo(HttpStatus.SEE_OTHER);
    }

    @Test
    void bad_requests_render_an_error_page() {
        assertThat(send("GET", "/authorize", Map.of()).status()).isEqualTo(HttpStatus.BAD_REQUEST);
        HttpResponse lost = send("GET", "/login", Map.of());
        assertThat(lost.status()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(lost.body()).contains("Something went wrong");
        assertThat(send("GET", "/login/callback/password", Map.of("code", "x")).status()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    void user_signs_out_after_confirming() {
        accessToken("openid");
        HttpResponse page = send("GET", "/end_session", Map.of("client_id", "spa"));
        assertThat(page.body()).contains("Sign out?", "&lt;b&gt;App&lt;/b&gt;").doesNotContain("<b>App");
        assertThat(jar).containsKey("__Host-tokido-session");
        HttpResponse done = send("POST", "/end_session", Map.of("_csrf", csrf(page.body())));
        assertThat(done.body()).contains("You are signed out");
        assertThat(jar).isEmpty();
        assertThat(send("PUT", "/end_session", Map.of()).status()).isEqualTo(HttpStatus.METHOD_NOT_ALLOWED);
        assertThat(router.paths()).contains("/end_session");
    }

    @ParameterizedTest
    @CsvSource({"/authorize,'GET, POST'", "/login,'GET, POST'", "/login/callback/password,GET"})
    void wrong_method_is_405(String path, String allow) {
        HttpResponse r = send("DELETE", path, Map.of());
        assertThat(r.status()).isEqualTo(HttpStatus.METHOD_NOT_ALLOWED);
        assertThat(r.headers()).containsEntry("Allow", allow);
    }

    @Test
    void loopback_issuer_uses_cookies_that_work_without_tls() {
        HttpResponse r = router("http://localhost:9000").route(new HttpRequest("GET", "/authorize", Map.of(), Map.of(),
                AUTHORIZE, Map.of(), Set.of()));
        assertThat(r.setCookies()).singleElement().asString().startsWith("tokido-login=").doesNotContain("Secure");
    }

    @Test
    void repeated_token_parameter_is_rejected() {
        HttpResponse r = router.route(new HttpRequest("POST", "/token", Map.of(), Map.of("grant_type", "x"),
                Map.of(), Map.of(), Set.of("grant_type")));
        assertThat(r.status()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(r.body()).contains("invalid_request");
    }

    @Test
    void every_advertised_path_is_routed() {
        for (String path : router.paths()) {
            assertThat(router.route(new HttpRequest("GET", path)).status()).isNotEqualTo(HttpStatus.NOT_FOUND);
        }
    }

    @Test
    void renderer_offers_login_options_and_refuses_unknown_views() {
        DefaultInteractionRenderer renderer = new DefaultInteractionRenderer();
        InteractionView view = new InteractionView("login", "https://idp/login", "token",
                RegisteredClient.builder("c").build(), null, Map.of(), "other", List.of(new LoginOption("up", "Up & go")));
        assertThat(renderer.render(view)).contains("name=\"login_option\" value=\"up\"", "Up &amp; go", ">other<");
        assertThatIllegalArgumentException().isThrownBy(() -> renderer.render(
                new InteractionView("otp", null, null, null, null, null, null, null))).withMessageContaining("otp");
    }

    @Test
    void consent_page_explains_the_scopes() {
        InteractionView view = new InteractionView("consent", "https://idp/login", "token",
                RegisteredClient.builder("c").clientName("<i>Partner").build(), null,
                Map.of("scopes", List.of("email", "x<y"), "username", "al&ice"), null, null);
        assertThat(new DefaultInteractionRenderer().render(view)).contains("See your email address", "x&lt;y",
                "&lt;i&gt;Partner", "al&amp;ice", "value=\"allow\"", "value=\"deny\"", "name=\"_csrf\"");
    }

    @Test
    void request_does_not_print_values() {
        assertThat(new HttpRequest("POST", "/login", Map.of(), Map.of("password", "hunter2"), Map.of(),
                Map.of("c", "cookievalue"), Set.of()).toString()).contains("password")
                .doesNotContain("hunter2", "cookievalue");
    }
}
