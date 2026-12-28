package io.tokido.identity.conformance;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.client.SecretHasher;
import io.tokido.identity.dev.InMemoryClientStore;
import io.tokido.identity.dev.InMemoryUserStore;
import io.tokido.identity.example.IdpApplication;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Runs the OpenID Foundation conformance suite (the certification plans Basic OP, Config OP and RP-Initiated Logout OP) against the example IdP.
 *
 * <p>Every module must end in a result the OpenID Foundation accepts for certification: PASSED, WARNING, REVIEW
 * (a human checks a screenshot) or SKIPPED (optional feature). Exceptions are listed with a reason in
 * {@code known-gaps.json}; a listed module that passes also fails the build, so the list cannot go stale.
 *
 * <p>Needs Docker on Linux: {@code mvn -pl tokido-identity-conformance -am -Poidf-conformance verify}. To use a suite
 * that is already running on {@code https://localhost:8443} with {@code target/conformance-tls.p12}, add {@code -Dconformance.external-suite=true}.
 */
class OidcConformanceIT {

    /** Plan and its variant; the Config OP plan sets the variant itself. */
    private static final Map<String, String> PLANS = Map.of(
            "oidcc-basic-certification-test-plan",
            "{\"server_metadata\":\"discovery\",\"client_registration\":\"static_client\"}",
            "oidcc-config-certification-test-plan", "{}",
            "oidcc-rp-initiated-logout-certification-test-plan",
            "{\"client_registration\":\"static_client\",\"response_type\":\"code\"}");
    private static final Set<String> ACCEPTED = Set.of("PASSED", "WARNING", "REVIEW", "SKIPPED");
    private static final String SUITE = "https://localhost:8443";
    private static final String ISSUER = "https://localhost:9443";
    private static final Path COMPOSE = Path.of("src/test/resources/docker-compose.yml");
    private static final Path TLS = Path.of("target/conformance-tls.p12").toAbsolutePath();
    private static final Path RESULTS = Path.of("target/conformance-results.json");
    private static final boolean EXTERNAL_SUITE = Boolean.getBoolean("conformance.external-suite");
    /** Modules of one plan share a callback URL and must run one after the other, so several plans run at once. */
    private static final int LANES = 4;

    private static final ObjectMapper JSON = new ObjectMapper();
    private static ConfigurableApplicationContext idp;
    private static HttpClient http;

    @BeforeAll
    static void start() throws Exception {
        Files.createDirectories(TLS.getParent());
        if (!Files.exists(TLS)) {
            run("keytool", "-genkeypair", "-alias", "localhost", "-keyalg", "RSA", "-keysize", "2048", "-validity", "30",
                    "-dname", "CN=localhost", "-ext", "san=dns:localhost,ip:127.0.0.1", "-storetype", "PKCS12",
                    "-keystore", TLS.toString(), "-storepass", "changeit");
        }
        idp = new SpringApplicationBuilder(IdpApplication.class).run("--server.port=9443",
                "--tokido.identity.issuer=" + ISSUER, "--server.ssl.key-store=" + TLS,
                "--server.ssl.key-store-password=changeit");
        registerClientsAndUser();
        http = httpClient();
        if (!EXTERNAL_SUITE) {
            run("docker", "compose", "-f", COMPOSE.toString(), "up", "-d");
        }
        waitForSuite();
    }

    @AfterAll
    static void stop() throws Exception {
        if (idp != null) {
            idp.close();
        }
        if (!EXTERNAL_SUITE) {
            run("docker", "compose", "-f", COMPOSE.toString(), "down", "-v");
        }
    }

    private static void registerClientsAndUser() {
        InMemoryClientStore clients = idp.getBean(InMemoryClientStore.class);
        SecretHasher hasher = idp.getBean(SecretHasher.class);
        String[] redirects = IntStream.range(0, LANES).mapToObj(i -> SUITE + "/test/a/tokido-" + i + "/callback")
                .flatMap(uri -> Stream.of(uri, uri + "?dummy1=lorem&dummy2=ipsum"))
                .toArray(String[]::new);
        for (String id : List.of("oidf-1", "oidf-2")) {
            // The Basic OP plan predates PKCE and does not send a challenge.
            clients.registerHashed(RegisteredClient.builder(id).requirePkce(false)
                    .secretHash(hasher.hash(id + "-secret-0123456789abcdef0123")).redirectUris(redirects)
                    .postLogoutRedirectUris(IntStream.range(0, LANES).mapToObj(
                            i -> SUITE + "/test/a/tokido-" + i + "/post_logout_redirect").toArray(String[]::new))
                    .grantTypes("authorization_code", "refresh_token")
                    .scopes("openid", "profile", "email", "address", "phone", "offline_access").build());
        }
        Map<String, Object> claims = Map.ofEntries(Map.entry("name", "Alice Example"),
                Map.entry("given_name", "Alice"), Map.entry("family_name", "Example"), Map.entry("middle_name", "M"),
                Map.entry("nickname", "al"), Map.entry("preferred_username", "alice"),
                Map.entry("profile", "https://example.com/alice"), Map.entry("picture", "https://example.com/a.png"),
                Map.entry("website", "https://example.com"), Map.entry("gender", "female"),
                Map.entry("birthdate", "1990-01-01"), Map.entry("zoneinfo", "Europe/Zurich"),
                Map.entry("locale", "en-US"), Map.entry("updated_at", 1700000000L),
                Map.entry("email", "alice@example.com"), Map.entry("email_verified", true),
                Map.entry("phone_number", "+1 555 0100"), Map.entry("phone_number_verified", true),
                Map.entry("address", Map.of("formatted", "1 Main St", "country", "US")));
        idp.getBean(InMemoryUserStore.class).register("alice-0001", "alice", "password", claims);
    }

    @Test
    void certification_plans() throws Exception {
        String config = Files.readString(Path.of("src/test/resources/oidf-config.json")).replace("@ISSUER@", ISSUER);
        Map<String, String> results = Collections.synchronizedMap(new TreeMap<>());
        try (ExecutorService lanes = Executors.newFixedThreadPool(LANES)) {
            List<Future<?>> running = new ArrayList<>();
            for (int i = 0; i < LANES; i++) {
                int lane = i;
                running.add(lanes.submit(() -> {
                    for (String plan : PLANS.keySet()) {
                        runLane(plan, lane, config.replace("@ALIAS@", "tokido-" + lane), results);
                    }
                    return null;
                }));
            }
            for (Future<?> f : running) {
                f.get();
            }
        } finally {
            long accepted = results.values().stream().filter(ACCEPTED::contains).count();
            Files.writeString(RESULTS, JSON.writerWithDefaultPrettyPrinter().writeValueAsString(
                    Map.of("passed", accepted, "total", results.size(), "modules", results)));
        }

        Set<String> failing = new TreeSet<>();
        results.forEach((module, result) -> {
            if (!ACCEPTED.contains(result)) {
                failing.add(module);
            }
        });
        Set<String> gaps = new TreeSet<>();
        JSON.readTree(Path.of("src/test/resources/known-gaps.json").toFile()).fieldNames().forEachRemaining(gaps::add);
        assertThat(results).as("modules run").hasSizeGreaterThan(30);
        assertThat(failing).as("failing modules; all results: " + results).isEqualTo(gaps);
    }

    private static void runLane(String planName, int lane, String config, Map<String, String> results)
            throws Exception {
        String plan = call("POST", "/api/plan?planName=" + planName + "&variant=" + encode(PLANS.get(planName)), config)
                .path("id").asText();
        JsonNode modules = call("GET", "/api/plan/" + plan, null).path("modules");
        for (int i = lane; i < modules.size(); i += LANES) {
            String module = modules.get(i).path("testModule").asText();
            String id = call("POST", "/api/runner?test=" + module + "&plan=" + plan + "&variant="
                    + encode(modules.get(i).path("variant").toString()), "").path("id").asText();
            String result = await(id);
            System.out.println("OIDF " + module + ": " + result);
            if (!ACCEPTED.contains(result) || "WARNING".equals(result)) {
                for (JsonNode entry : call("GET", "/api/log/" + id, null)) {
                    if (Set.of("FAILURE", "WARNING").contains(entry.path("result").asText())) {
                        System.out.println("  " + entry.path("result").asText() + " " + entry.path("src").asText()
                                + ": " + entry.path("msg").asText());
                    }
                }
            }
            results.put(module, result);
        }
    }

    private static String await(String id) throws Exception {
        Instant deadline = Instant.now().plus(Duration.ofSeconds(90));
        while (Instant.now().isBefore(deadline)) {
            JsonNode info = call("GET", "/api/info/" + id, null);
            if (Set.of("FINISHED", "INTERRUPTED").contains(info.path("status").asText())) {
                String result = info.path("result").asText();
                return "INTERRUPTED".equals(info.path("status").asText()) && ACCEPTED.contains(result)
                        ? "INTERRUPTED" : result;
            }
            Thread.sleep(500);
        }
        call("DELETE", "/api/runner/" + id, null);
        return "TIMEOUT";
    }

    private static JsonNode call(String method, String path, String body) throws Exception {
        HttpResponse<String> response = http.send(HttpRequest.newBuilder(URI.create(SUITE + path))
                .header("Content-Type", "application/json").timeout(Duration.ofSeconds(60))
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() / 100 != 2) {
            throw new IllegalStateException(method + " " + path + ": " + response.statusCode() + " " + response.body());
        }
        return JSON.readTree(response.body());
    }

    private static void waitForSuite() throws Exception {
        Instant deadline = Instant.now().plus(Duration.ofMinutes(5));
        while (true) {
            try {
                call("GET", "/api/plan/available", null);
                return;
            } catch (IOException | IllegalStateException e) {
                if (Instant.now().isAfter(deadline)) {
                    throw new IllegalStateException("the conformance suite did not start", e);
                }
                Thread.sleep(2000);
            }
        }
    }

    /** Trusts exactly the generated certificate. */
    private static HttpClient httpClient() throws Exception {
        KeyStore certificate = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(TLS)) {
            certificate.load(in, "changeit".toCharArray());
        }
        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("suite", certificate.getCertificate(certificate.aliases().nextElement()));
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(trust);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, factory.getTrustManagers(), null);
        return HttpClient.newBuilder().sslContext(context).build();
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static void run(String... command) throws Exception {
        int exit = new ProcessBuilder(command).inheritIO().start().waitFor();
        if (exit != 0) {
            throw new IllegalStateException("exit " + exit + ": " + String.join(" ", command));
        }
    }
}
