package io.tokido.identity.engine.authorize;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.tokido.identity.authn.AuthnStep;
import io.tokido.identity.authn.InteractionView;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.config.DiscoveryConfig;
import io.tokido.identity.dev.InMemoryClientStore;
import io.tokido.identity.dev.InMemoryConsentStore;
import io.tokido.identity.dev.InMemoryEncryptionKeyStore;
import io.tokido.identity.dev.InMemoryGrantStore;
import io.tokido.identity.dev.InMemoryUserStore;
import io.tokido.identity.engine.IdentityEngine;
import io.tokido.identity.engine.authn.Pbkdf2PasswordHasher;
import io.tokido.identity.engine.grant.TokenResult;
import io.tokido.identity.engine.signing.NimbusTokenSigner;
import io.tokido.identity.engine.util.Hashes;
import io.tokido.identity.test.Fixtures;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/** Drives the engine through a login the way a browser and a client would. */
final class Flow {

    static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    static final String CB = "https://app.example.com/cb";

    /** A clock tests can move. */
    static final class MovableClock extends Clock {
        Instant now = Instant.parse("2026-06-26T00:00:00Z");

        @Override public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override public Instant instant() {
            return now;
        }

        void advance(Duration by) {
            now = now.plus(by);
        }
    }

    final MovableClock clock = new MovableClock();
    final Pbkdf2PasswordHasher passwords = new Pbkdf2PasswordHasher(1000);
    final InMemoryUserStore users = new InMemoryUserStore(passwords);
    final InMemoryClientStore clients = new InMemoryClientStore(Fixtures.stubSecretHasher());
    final InMemoryGrantStore grants = new InMemoryGrantStore();
    final InMemoryConsentStore consents = new InMemoryConsentStore();
    final InMemoryEncryptionKeyStore cookieKeys = new InMemoryEncryptionKeyStore(clock);
    final IdentityEngine engine;
    BrowserState browser = BrowserState.EMPTY;

    Flow() {
        this(b -> { });
    }

    Flow(List<AuthnStep> steps) {
        this(b -> b.authnSteps(steps));
    }

    Flow(Consumer<IdentityEngine.Builder> customizer) {
        users.register("sub-alice", "alice", "wonderland", Map.of("name", "Alice"));
        clients.registerHashed(RegisteredClient.builder("spa").redirectUris(CB, "http://127.0.0.1/native")
                .grantTypes("authorization_code", "refresh_token")
                .scopes("openid", "email", "read", "offline_access").build());
        clients.registerHashed(RegisteredClient.builder("partner").redirectUris(CB).requireConsent(true)
                .grantTypes("authorization_code").scopes("openid", "email").build());
        clients.registerHashed(RegisteredClient.builder("web").secretHash("stub:s3cret").requirePkce(false)
                .redirectUris(CB, CB + "?x=1").grantTypes("authorization_code").scopes("openid", "read").build());
        clients.registerHashed(RegisteredClient.builder("machine").secretHash("stub:s3cret")
                .redirectUris(CB).grantTypes("client_credentials").scopes("read").build());
        IdentityEngine.Builder builder = IdentityEngine.builder()
                .discoveryConfig(new DiscoveryConfig(URI.create("https://idp.example.com")))
                .keyStore(Fixtures.singleKeyStore(Fixtures.rsaSigningKey("k1"))).clock(clock)
                .tokenSigner(new NimbusTokenSigner()).clientStore(clients).secretHasher(Fixtures.stubSecretHasher())
                .userStore(users).grantStore(grants).consentStore(consents).encryptionKeyStore(cookieKeys).passwordHasher(passwords);
        customizer.accept(builder);
        engine = builder.build();
    }

    static Map<String, String> request(String... overrides) {
        Map<String, String> p = new HashMap<>(Map.of("client_id", "spa", "redirect_uri", CB, "response_type", "code",
                "scope", "openid", "state", "st&te", "nonce", "n-1",
                "code_challenge", Hashes.sha256(VERIFIER), "code_challenge_method", "S256"));
        for (int i = 0; i < overrides.length; i += 2) {
            if (overrides[i + 1] == null) {
                p.remove(overrides[i]);
            } else {
                p.put(overrides[i], overrides[i + 1]);
            }
        }
        return p;
    }

    private AuthorizeResult track(AuthorizeResult result) {
        browser = result.browser();
        return result;
    }

    AuthorizeResult authorize(Map<String, String> params) {
        return track(engine.authorization().orElseThrow().authorize(params, Set.of(), browser));
    }

    AuthorizeResult resume() {
        return track(engine.authorization().orElseThrow().resume(browser));
    }

    AuthorizeResult callback(String step, Map<String, String> params) {
        return track(engine.authorization().orElseThrow().callback(step, params, browser));
    }

    /** Submit with the CSRF token of the page currently shown. */
    AuthorizeResult submit(String... fields) {
        InteractionView view = ((AuthorizeResult.Page) resume()).view();
        Map<String, String> form = new HashMap<>(Map.of(InteractionView.CSRF_FIELD, view.csrfToken()));
        for (int i = 0; i < fields.length; i += 2) {
            form.put(fields[i], fields[i + 1]);
        }
        return submitRaw(form);
    }

    AuthorizeResult submitRaw(Map<String, String> form) {
        return track(engine.authorization().orElseThrow().submit(form, browser));
    }

    /** Authorize and log in as Alice; returns the redirect parameters. */
    Map<String, String> login(Map<String, String> params) {
        authorize(params);
        return redirectParams(submit("username", "alice", "password", "wonderland"));
    }

    static Map<String, String> redirectParams(AuthorizeResult result) {
        String location = ((AuthorizeResult.Redirect) result).location();
        Map<String, String> params = new HashMap<>();
        for (String pair : location.substring(location.indexOf('?') + 1).split("&")) {
            String[] kv = pair.split("=", 2);
            params.put(kv[0], URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
        }
        return params;
    }

    TokenResult exchange(String code, String... overrides) {
        Map<String, String> form = new HashMap<>(Map.of("grant_type", "authorization_code", "client_id", "spa",
                "redirect_uri", CB, "code_verifier", VERIFIER, "code", code));
        for (int i = 0; i < overrides.length; i += 2) {
            if (overrides[i + 1] == null) {
                form.remove(overrides[i]);
            } else {
                form.put(overrides[i], overrides[i + 1]);
            }
        }
        return engine.token(null, form);
    }

    TokenResult refresh(String token, String... extra) {
        Map<String, String> form = new HashMap<>(Map.of("grant_type", "refresh_token", "client_id", "spa",
                "refresh_token", token));
        for (int i = 0; i < extra.length; i += 2) {
            form.put(extra[i], extra[i + 1]);
        }
        return engine.token(null, form);
    }

    static JWTClaimsSet claims(String jwt) {
        try {
            return SignedJWT.parse(jwt).getJWTClaimsSet();
        } catch (java.text.ParseException e) {
            throw new IllegalStateException(e);
        }
    }
}
