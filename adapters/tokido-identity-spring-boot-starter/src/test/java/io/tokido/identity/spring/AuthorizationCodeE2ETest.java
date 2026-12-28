package io.tokido.identity.spring;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jwt.SignedJWT;
import io.tokido.identity.client.ClientStore;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.client.SecretHasher;
import io.tokido.identity.dev.InMemoryClientStore;
import io.tokido.identity.dev.InMemoryUserStore;
import io.tokido.identity.engine.util.Hashes;
import io.tokido.identity.user.PasswordHasher;
import io.tokido.identity.user.UserStore;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;

import java.net.CookieManager;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/** Code flow with PKCE over real HTTP, with a real cookie jar and defaults from the auto-configuration. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "tokido.identity.issuer=http://localhost", "tokido.identity.dev-keys=true",
        "tokido.identity.id-token-ttl=PT7M", "tokido.identity.refresh-token-ttl=P2D", "tokido.identity.code-ttl=PT30S",
        "tokido.identity.interaction-ttl=PT10M", "tokido.identity.session-ttl=PT1H",
        "tokido.identity.password-login=true", "tokido.identity.scope-claims.roles=groups,department"})
class AuthorizationCodeE2ETest {

    private static final String VERIFIER = "v".repeat(43);

    @TestConfiguration
    static class Stores {
        @Bean
        ClientStore clientStore(SecretHasher hasher) {
            InMemoryClientStore store = new InMemoryClientStore(hasher);
            store.registerHashed(RegisteredClient.builder("spa").redirectUris("https://app.example.com/cb")
                    .grantTypes("authorization_code", "refresh_token").scopes("openid", "offline_access", "roles").build());
            return store;
        }

        @Bean
        UserStore userStore(PasswordHasher hasher) {
            InMemoryUserStore users = new InMemoryUserStore(hasher);
            users.register("sub-1", "zoë", "pässword", Map.of("groups", List.of("admin")));
            return users;
        }
    }

    @Value("${local.server.port}")
    int port;

    private final HttpClient browser = HttpClient.newBuilder().cookieHandler(new CookieManager()).build();

    private static String encode(Map<String, String> params) {
        return params.entrySet().stream().map(e -> e.getKey() + "="
                + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8)).collect(Collectors.joining("&"));
    }

    private HttpResponse<String> get(String path) throws Exception {
        return browser.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(String path, Map<String, String> form) throws Exception {
        return browser.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(encode(form))).build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void user_logs_in_and_the_client_gets_an_id_token() throws Exception {
        String authorize = "/authorize?" + encode(Map.of("client_id", "spa", "response_type", "code",
                "redirect_uri", "https://app.example.com/cb", "scope", "openid offline_access roles", "nonce", "n", "state", "a b",
                "code_challenge", Hashes.sha256(VERIFIER), "code_challenge_method", "S256"));
        assertThat(get(authorize).headers().firstValue("Location")).contains("http://localhost/login");

        HttpResponse<String> page = get("/login");
        assertThat(page.headers().firstValue("Content-Type").orElseThrow()).startsWith("text/html");
        String csrf = page.body().replaceAll("(?s).*name=\"_csrf\" value=\"([^\"]+)\".*", "$1");

        HttpResponse<String> done = post("/login", Map.of("_csrf", csrf, "username", "zoë", "password", "pässword"));
        assertThat(done.statusCode()).isEqualTo(303);
        String location = done.headers().firstValue("Location").orElseThrow();
        assertThat(location).startsWith("https://app.example.com/cb?code=").contains("&state=a+b");

        HttpResponse<String> tokens = post("/token", Map.of("grant_type", "authorization_code", "client_id", "spa",
                "code", location.replaceAll(".*code=([^&]+).*", "$1"), "code_verifier", VERIFIER,
                "redirect_uri", "https://app.example.com/cb"));
        assertThat(tokens.statusCode()).isEqualTo(200);
        SignedJWT idToken = SignedJWT.parse(JsonPath.read(tokens.body(), "$.id_token"));
        assertThat(idToken.getJWTClaimsSet().getSubject()).isEqualTo("sub-1");
        assertThat(Duration.between(idToken.getJWTClaimsSet().getIssueTime().toInstant(),
                idToken.getJWTClaimsSet().getExpirationTime().toInstant())).isEqualTo(Duration.ofMinutes(7));

        HttpResponse<String> userInfo = browser.send(HttpRequest.newBuilder(
                URI.create("http://localhost:" + port + "/userinfo")).header("Authorization",
                "Bearer " + JsonPath.read(tokens.body(), "$.access_token")).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(userInfo.body()).isEqualTo("{\"sub\":\"sub-1\",\"groups\":[\"admin\"]}");
        assertThat(post("/token", Map.of("grant_type", "refresh_token", "client_id", "spa",
                "refresh_token", JsonPath.read(tokens.body(), "$.refresh_token"))).statusCode()).isEqualTo(200);
        assertThat(post("/revoke", Map.of("client_id", "spa", "token",
                JsonPath.read(tokens.body(), "$.access_token"))).statusCode()).isEqualTo(200);
        assertThat(post("/introspect", Map.of("client_id", "spa", "token", "x")).statusCode()).isEqualTo(400);

        // Single sign-on: the second request needs no login page.
        assertThat(get(authorize + "&prompt=none").headers().firstValue("Location").orElseThrow())
                .startsWith("https://app.example.com/cb?code=");
        // Duplicates are detected in the raw query.
        assertThat(get(authorize + "&scope=openid").headers().firstValue("Location").orElseThrow())
                .contains("error=invalid_request");
        // java.net.URI refuses to send a malformed escape; URL does not.
        var malformed = (HttpURLConnection) new URL("http://localhost:" + port + "/authorize?client_id=%zz&flag&&")
                .openConnection();
        assertThat(malformed.getResponseCode()).isEqualTo(400);
    }

    @Test
    void user_store_without_encryption_keys_fails_at_startup_with_a_hint() {
        new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(TokidoIdentityAutoConfiguration.class))
                .withPropertyValues("tokido.identity.issuer=https://idp.example.com")
                .withBean(io.tokido.identity.key.KeyStore.class,
                        () -> io.tokido.identity.dev.InMemoryKeyStore.ephemeral(java.time.Clock.systemUTC()))
                .withBean(UserStore.class, () -> new InMemoryUserStore(
                        new io.tokido.identity.engine.authn.Pbkdf2PasswordHasher(1000)))
                .run(context -> assertThat(context).getFailure().rootCause()
                        .hasMessageContaining("EncryptionKeyStore"));
    }
}
