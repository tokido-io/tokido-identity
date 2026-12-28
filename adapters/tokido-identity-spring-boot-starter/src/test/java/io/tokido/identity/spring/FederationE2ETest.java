package io.tokido.identity.spring;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jwt.SignedJWT;
import io.tokido.identity.client.ClientStore;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.client.SecretHasher;
import io.tokido.identity.dev.InMemoryClientStore;
import io.tokido.identity.dev.InMemoryUserStore;
import io.tokido.identity.user.PasswordHasher;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

import java.net.CookieManager;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** One Tokido provider logging users in through another. */
class FederationE2ETest {

    private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    @Configuration
    @EnableAutoConfiguration
    static class Provider {

        @Bean
        ClientStore clientStore(SecretHasher hasher, Environment env) {
            InMemoryClientStore clients = new InMemoryClientStore(hasher);
            clients.registerHashed(RegisteredClient.builder("app").redirectUris("http://localhost:1/cb")
                    .grantTypes("authorization_code").scopes("openid", "email").build());
            clients.registerHashed(RegisteredClient.builder("downstream").secretHash(hasher.hash("s"))
                    .redirectUris(env.getProperty("test.downstream", "http://localhost:2") + "/login/callback/corp")
                    .grantTypes("authorization_code").scopes("openid", "profile", "email").build());
            return clients;
        }

        @Bean
        InMemoryUserStore userStore(PasswordHasher hasher) {
            return new InMemoryUserStore(hasher);
        }
    }

    private static int freePort() throws Exception {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    private static ConfigurableApplicationContext start(String issuer, String... properties) {
        return new SpringApplicationBuilder(Provider.class).properties(properties).run(
                "--server.port=" + URI.create(issuer).getPort(), "--tokido.identity.issuer=" + issuer,
                "--tokido.identity.dev-keys=true");
    }

    private final HttpClient browser = HttpClient.newBuilder().cookieHandler(new CookieManager())
            .followRedirects(HttpClient.Redirect.NEVER).build();

    /** Follow redirects until a page, or until the application's own redirect URI. */
    private HttpResponse<String> open(HttpRequest request) throws Exception {
        HttpResponse<String> response = browser.send(request, HttpResponse.BodyHandlers.ofString());
        while (response.statusCode() == 303 && !location(response).startsWith("http://localhost:1/")) {
            response = browser.send(HttpRequest.newBuilder(URI.create(location(response))).build(),
                    HttpResponse.BodyHandlers.ofString());
        }
        return response;
    }

    private static String location(HttpResponse<?> response) {
        return response.headers().firstValue("Location").orElseThrow();
    }

    private static HttpRequest post(String uri, Map<String, String> form) {
        return HttpRequest.newBuilder(URI.create(uri)).header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form.entrySet().stream().map(e -> e.getKey() + "="
                        + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8)).collect(Collectors.joining("&"))))
                .build();
    }

    private static String find(String regex, String text) {
        Matcher matcher = Pattern.compile(regex).matcher(text);
        assertThat(matcher.find()).as(regex).isTrue();
        return matcher.group(1);
    }

    @Test
    void user_of_one_provider_logs_in_at_the_other() throws Exception {
        // Two host names, because browsers share cookies between ports of one host.
        String corp = "http://127.0.0.1:" + freePort();
        String shop = "http://localhost:" + freePort();
        try (var upstream = start(corp, "test.downstream=" + shop);
             var downstream = start(shop, "tokido.identity.password-login=false",
                     "tokido.identity.federation.corp.issuer=" + corp,
                     "tokido.identity.federation.corp.client-id=downstream",
                     "tokido.identity.federation.corp.client-secret=s",
                     "tokido.identity.federation.corp.label=Corporate login")) {
            upstream.getBean(InMemoryUserStore.class).register("emp-7", "eve", "pw",
                    Map.of("email", "eve@corp.example"));

            HttpResponse<String> choice = open(HttpRequest.newBuilder(URI.create(shop + "/authorize?client_id=app"
                    + "&response_type=code&scope=openid%20email&redirect_uri=http://localhost:1/cb&code_challenge="
                    + CHALLENGE + "&code_challenge_method=S256")).build());
            assertThat(choice.body()).contains("Corporate login").doesNotContain("password");

            HttpResponse<String> corpLogin = open(post(shop + "/login", Map.of("login_option", "corp",
                    "_csrf", find("name=\"_csrf\" value=\"([^\"]+)", choice.body()))));
            assertThat(corpLogin.uri().toString()).isEqualTo(corp + "/login");

            HttpResponse<String> done = open(post(corp + "/login", Map.of("username", "eve", "password", "pw",
                    "_csrf", find("name=\"_csrf\" value=\"([^\"]+)", corpLogin.body()))));
            HttpResponse<String> tokens = open(post(shop + "/token", Map.of("grant_type", "authorization_code",
                    "client_id", "app", "code", find("code=([^&]+)", location(done)),
                    "redirect_uri", "http://localhost:1/cb", "code_verifier", VERIFIER)));

            String subject = SignedJWT.parse(JsonPath.<String>read(tokens.body(), "$.id_token")).getJWTClaimsSet()
                    .getSubject();
            assertThat(subject).startsWith("fed-");
            assertThat(downstream.getBean(InMemoryUserStore.class).findBySubject(subject).orElseThrow().claims())
                    .containsEntry("email", "eve@corp.example");
        }
    }

    @Test
    void incomplete_settings_fail_at_startup() throws Exception {
        String issuer = "http://localhost:" + freePort();
        assertThatThrownBy(() -> start(issuer, "tokido.identity.federation.corp.issuer=" + issuer))
                .rootCause().hasMessageContaining("tokido.identity.federation.corp needs issuer and client-id");
    }
}
