package io.tokido.identity.engine.authorize;

import io.tokido.identity.claims.ClaimsEnricher;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.engine.authn.PasswordAuthnStep;
import io.tokido.identity.engine.grant.TokenResult;
import io.tokido.identity.engine.userinfo.UserInfoResult;
import io.tokido.identity.event.EventListener;
import io.tokido.identity.event.IdentityEvent;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** The {@code claims} parameter (OpenID Connect Core §5.5) and {@code acr} requests. */
class ClaimsParameterTest {

    private static final String EMAIL_IN_BOTH = "{\"userinfo\":{\"email\":{\"essential\":true},\"name\":null},"
            + "\"id_token\":{\"email\":null,\"email_verified\":null}}";

    private final Flow flow = new Flow();

    ClaimsParameterTest() {
        flow.users.register("sub-alice", "alice", "wonderland", Map.of("name", "Alice", "email", "a@example.com"));
    }

    private static Flow withAcr(String acr) {
        // The step reads the users of another flow; both have the same Alice.
        Flow plain = new Flow();
        return new Flow(b -> b.authnSteps(List.of(new PasswordAuthnStep(plain.users, plain.passwords, acr))));
    }

    private TokenResult.Success tokens(Map<String, String> request) {
        return (TokenResult.Success) flow.exchange(flow.login(request).get("code"));
    }

    private Map<String, Object> userInfo(TokenResult.Success tokens) {
        return ((UserInfoResult.Success) flow.engine.userInfo(tokens.response().accessToken())).claims();
    }

    @Test
    void single_claims_are_returned_where_they_were_requested() {
        TokenResult.Success tokens = tokens(Flow.request("claims", EMAIL_IN_BOTH));
        // "name" belongs to the profile scope, which this client may not use.
        assertThat(userInfo(tokens)).isEqualTo(Map.of("sub", "sub-alice", "email", "a@example.com"));
        assertThat(Flow.claims(tokens.response().idToken()).getClaims()).containsEntry("email", "a@example.com")
                .doesNotContainKeys("name", "email_verified");
    }

    @Test
    void nothing_is_released_without_the_parameter() {
        TokenResult.Success tokens = tokens(Flow.request());
        assertThat(userInfo(tokens)).isEqualTo(Map.of("sub", "sub-alice"));
        assertThat(Flow.claims(tokens.response().accessToken()).getClaims()).doesNotContainKey("userinfo_claims");
    }

    @Test
    void requested_claims_survive_every_refresh() {
        TokenResult.Success tokens = tokens(Flow.request("claims", EMAIL_IN_BOTH, "scope", "openid offline_access"));
        for (int i = 0; i < 2; i++) {
            tokens = (TokenResult.Success) flow.refresh(tokens.response().refreshToken());
            assertThat(userInfo(tokens)).containsEntry("email", "a@example.com");
            assertThat(Flow.claims(tokens.response().idToken()).getClaims()).containsEntry("email", "a@example.com");
        }
    }

    @Test
    void a_narrowed_refresh_drops_the_claims_of_the_scopes_it_gives_up() {
        TokenResult.Success login = tokens(Flow.request("claims", EMAIL_IN_BOTH, "scope", "openid email offline_access"));
        TokenResult.Success narrow = (TokenResult.Success) flow.refresh(login.response().refreshToken(), "scope", "openid");
        assertThat(userInfo(narrow)).containsOnlyKeys("sub");
        assertThat(Flow.claims(narrow.response().idToken()).getClaims()).doesNotContainKey("email");
        TokenResult.Success full = (TokenResult.Success) flow.refresh(narrow.response().refreshToken());
        assertThat(userInfo(full)).containsKey("email");
        assertThat(Flow.claims(full.response().idToken()).getClaims()).containsKey("email");
    }

    @Test
    void a_right_password_is_audited_even_if_the_login_is_not_the_one_demanded() {
        List<IdentityEvent> events = new ArrayList<>();
        Flow audited = new Flow(b -> b.register((EventListener) events::add));
        audited.login(Flow.request("claims", "{\"id_token\":{\"acr\":{\"essential\":true,\"value\":\"nope\"}}}"));
        audited.login(Flow.request("claims", "{\"id_token\":{\"sub\":{\"value\":\"sub-bob\"}}}"));
        assertThat(events).containsExactly(
                new IdentityEvent.LoginFailed(audited.clock.now, "spa", "password", "sub-alice", "unmet_acr"),
                new IdentityEvent.LoginFailed(audited.clock.now, "spa", "password", "sub-alice", "different_user"));
    }

    @Test
    void the_value_of_an_enricher_wins() {
        Flow masked = new Flow(b -> b.register((ClaimsEnricher) ctx -> Map.of("email", "masked")));
        masked.users.register("sub-alice", "alice", "wonderland", Map.of("email", "a@example.com"));
        var tokens = (TokenResult.Success) masked.exchange(
                masked.login(Flow.request("claims", EMAIL_IN_BOTH)).get("code"));
        assertThat(Flow.claims(tokens.response().idToken()).getClaims()).containsEntry("email", "masked");
    }

    @Test
    void the_parameter_has_no_meaning_without_openid() {
        TokenResult.Success tokens = tokens(Flow.request("claims", EMAIL_IN_BOTH, "scope", "read"));
        assertThat(tokens.response().idToken()).isNull();
        assertThat(Flow.claims(tokens.response().accessToken()).getClaims()).doesNotContainKey("userinfo_claims");
    }

    @Test
    void protocol_claims_cannot_be_requested_into_a_token() {
        flow.users.register("sub-alice", "alice", "wonderland", Map.of("acr", "forged", "email", "a@example.com"));
        TokenResult.Success tokens = tokens(Flow.request("claims", "{\"id_token\":{\"acr\":null,\"email\":null}}"));
        assertThat(Flow.claims(tokens.response().idToken()).getClaims()).doesNotContainKey("acr").containsKey("email");
    }

    @Test
    void the_user_consents_to_the_scope_a_claim_belongs_to() {
        Map<String, String> plain = Flow.request("client_id", "partner");
        flow.authorize(plain);
        flow.submit("username", "alice", "password", "wonderland");
        assertThat(Flow.redirectParams(flow.submit("consent", "allow"))).containsKey("code");
        flow.authorize(Flow.request("client_id", "partner", "claims", "{\"id_token\":{\"email\":null}}"));
        assertThat(((AuthorizeResult.Page) flow.resume()).view().model())
                .containsEntry("scopes", List.of("email", "openid"));
    }

    @Test
    void a_claim_of_a_requested_scope_asks_for_nothing_more() {
        Flow custom = new Flow(b -> b.scopeClaims(Map.of("contact", Set.of("email"))));
        custom.clients.registerHashed(RegisteredClient.builder("crm").redirectUris(Flow.CB).requireConsent(true)
                .grantTypes("authorization_code").scopes("openid", "email", "contact").build());
        custom.authorize(Flow.request("client_id", "crm", "scope", "openid email",
                "claims", "{\"id_token\":{\"email\":null}}"));
        var page = (AuthorizeResult.Page) custom.submit("username", "alice", "password", "wonderland");
        assertThat(page.view().model()).containsEntry("scopes", List.of("email", "openid"));
        // Allowed once, the same scope covers the claim alone, too.
        custom.submit("consent", "allow");
        assertThat(Flow.redirectParams(custom.authorize(Flow.request("client_id", "crm", "prompt", "none",
                "claims", "{\"id_token\":{\"email\":null}}")))).containsKey("code");
    }

    @ParameterizedTest
    @ValueSource(strings = {"nope", "[]", "{\"userinfo\":3}", "{\"id_token\":{\"acr\":\"1\"}}",
            "{\"id_token\":{\"sub\":{\"values\":[\"a\",\"b\"]}}}", "{\"id_token\":{\"sub\":{\"value\":123}}}",
            "{\"id_token\":{\"sub\":{\"values\":\"sub-bob\"}}}",
            "{\"id_token\":{\"acr\":{\"essential\":true,\"values\":[2]}}}",
            "{\"id_token\":{\"acr\":{\"essential\":true,\"values\":[]}}}",
            "{\"id_token\":{\"acr\":{\"essential\":true,\"values\":\"2\"}}}",
            "{\"id_token\":{\"acr\":{\"essential\":true,\"value\":2}}}",
            "{\"id_token\":{\"acr\":{\"essential\":\"true\",\"value\":\"2\"}}}",
            "{\"id_token\":{\"acr\":{\"essential\":true,\"value\":null}}}",
            "{\"id_token\":{\"acr\":{\"essential\":true,\"values\":null}}}",
            "{\"id_token\":{\"sub\":{\"value\":null}}}"})
    void malformed_requests_are_rejected(String claims) {
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("claims", claims))))
                .containsEntry("error", "invalid_request");
    }

    @ParameterizedTest
    @ValueSource(strings = {"{\"id_token\":{\"acr\":null,\"sub\":null}}", "{\"id_token\":{\"acr\":{\"essential\":true}}}",
            "{}", "{\"userinfo\":null}"})
    void requests_without_a_value_demand_nothing(String claims) {
        assertThat(flow.login(Flow.request("claims", claims))).containsKey("code");
    }

    @Test
    void only_the_requested_subject_may_log_in() {
        String alice = "{\"id_token\":{\"sub\":{\"value\":\"sub-alice\"}}}";
        String bob = alice.replace("alice", "bob");
        assertThat(flow.login(Flow.request("claims", bob))).containsKey("error").doesNotContainKey("code");
        assertThat(flow.login(Flow.request("claims", alice))).containsKey("code");
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("claims", bob, "prompt", "none"))))
                .containsEntry("error", "login_required");
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("claims", alice, "prompt", "none"))))
                .containsKey("code");
    }

    @Test
    void acr_is_a_wish_unless_it_is_essential() {
        Flow level1 = withAcr("1");
        String essential = "{\"id_token\":{\"acr\":{\"essential\":true,\"values\":[\"%s\"]}}}";
        assertThat(level1.engine.discoveryJson()).contains("\"acr_values_supported\":[\"1\"]");
        var wish = (TokenResult.Success) level1.exchange(level1.login(Flow.request("acr_values", "9")).get("code"));
        assertThat(Flow.claims(wish.response().idToken()).getClaims()).containsEntry("acr", "1");

        level1.browser = BrowserState.EMPTY;
        assertThat(level1.login(Flow.request("claims", essential.formatted("1")))).containsKey("code");
        // acr_values is a wish, so it does not widen what is essential.
        assertThat(level1.login(Flow.request("claims", essential.formatted("2"), "acr_values", "1")))
                .containsEntry("error", "unmet_authentication_requirements");
        assertThat(Flow.redirectParams(level1.authorize(
                Flow.request("claims", essential.formatted("2"), "prompt", "none"))))
                .containsEntry("error", "login_required");
    }

    @Test
    void discovery_advertises_the_parameter_but_no_acr_by_default() {
        assertThat(flow.engine.discoveryJson()).contains("\"claims_parameter_supported\":true")
                .doesNotContain("acr_values_supported");
    }
}
