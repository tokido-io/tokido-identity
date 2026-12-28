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
        users.register("sub-1", "alice", "wonderland", Map.of());
        InMemoryClientStore clients = new InMemoryClientStore(Fixtures.stubSecretHasher());
        clients.registerHashed(RegisteredClient.builder("spa").clientName("<b>App</b>")
                .redirectUris("https://app.example.com/cb").grantTypes("authorization_code").scopes("openid").build());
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
        assertThat(send("GET", "/login/callback", Map.of("code", "x")).status()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @ParameterizedTest
    @CsvSource({"/authorize,'GET, POST'", "/login,'GET, POST'", "/login/callback,GET"})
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
        for (String path : Router.paths()) {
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
    void request_does_not_print_values() {
        assertThat(new HttpRequest("POST", "/login", Map.of(), Map.of("password", "hunter2"), Map.of(),
                Map.of("c", "cookievalue"), Set.of()).toString()).contains("password")
                .doesNotContain("hunter2", "cookievalue");
    }
}
