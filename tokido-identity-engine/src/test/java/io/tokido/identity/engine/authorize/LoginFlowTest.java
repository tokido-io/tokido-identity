package io.tokido.identity.engine.authorize;

import com.nimbusds.jose.JWSObject;
import com.nimbusds.jwt.JWTClaimsSet;
import io.tokido.identity.authn.InteractionView;
import io.tokido.identity.engine.grant.TokenResult;
import io.tokido.identity.engine.userinfo.UserInfoResult;
import io.tokido.identity.engine.util.Hashes;
import io.tokido.identity.grant.OAuthError;
import io.tokido.identity.grant.TokenResponse;
import io.tokido.identity.user.User;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Date;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

/** The code flow from request to tokens, sessions, and what happens when someone tampers with it. */
class LoginFlowTest {

    private final Flow flow = new Flow();

    private static void assertInvalidGrant(TokenResult result) {
        assertThat(result).isInstanceOfSatisfying(TokenResult.Error.class,
                e -> assertThat(e.error()).isEqualTo(OAuthError.INVALID_GRANT));
    }

    private static TokenResponse success(TokenResult result) {
        assertThat(result).isInstanceOf(TokenResult.Success.class);
        return ((TokenResult.Success) result).response();
    }

    @Test
    void login_yields_a_code_that_buys_an_access_token_and_an_id_token() throws Exception {
        Map<String, String> redirect = flow.login(Flow.request());
        assertThat(redirect).containsEntry("state", "st&te").containsEntry("iss", "https://idp.example.com");
        assertThat(flow.browser.session()).isNotNull();
        assertThat(flow.browser.interaction()).isNull();
        Date loginTime = Date.from(flow.clock.now);
        flow.clock.advance(Duration.ofSeconds(10));

        TokenResponse tokens = success(flow.exchange(redirect.get("code")));

        JWTClaimsSet id = Flow.claims(tokens.idToken());
        assertThat(id.getIssuer()).isEqualTo("https://idp.example.com");
        assertThat(id.getSubject()).isEqualTo("sub-alice");
        assertThat(id.getAudience()).containsExactly("spa");
        assertThat(id.getStringClaim("nonce")).isEqualTo("n-1");
        assertThat(id.getDateClaim("auth_time")).isEqualTo(loginTime);
        assertThat(id.getStringListClaim("amr")).containsExactly("pwd");
        assertThat(id.getStringClaim("at_hash")).isEqualTo(Hashes.leftHalfSha256(tokens.accessToken()));
        assertThat(id.getClaims()).doesNotContainKeys("acr", "name");

        JWTClaimsSet access = Flow.claims(tokens.accessToken());
        assertThat(access.getSubject()).isEqualTo("sub-alice");
        assertThat(access.getStringClaim("grant_id")).isNotBlank();
        assertThat(JWSObject.parse(tokens.accessToken()).getHeader().getType().getType()).isEqualTo("at+jwt");
        assertThat(JWSObject.parse(tokens.idToken()).getHeader().getType().getType()).isEqualTo("JWT");
    }

    @Test
    void plain_oauth_request_gets_no_id_token() {
        String code = flow.login(Flow.request("scope", "read")).get("code");
        assertThat(success(flow.exchange(code)).idToken()).isNull();
    }

    @Test
    void replayed_code_fails_and_revokes_the_tokens_already_issued() throws Exception {
        String code = flow.login(Flow.request()).get("code");
        String grantId = Flow.claims(success(flow.exchange(code)).accessToken()).getStringClaim("grant_id");
        assertThat(flow.grants.isGrantRevoked(grantId)).isFalse();

        assertInvalidGrant(flow.exchange(code));
        assertThat(flow.grants.isGrantRevoked(grantId)).isTrue();
    }

    @Test
    void replay_by_another_client_does_not_revoke() throws Exception {
        String code = flow.login(Flow.request()).get("code");
        String grantId = Flow.claims(success(flow.exchange(code)).accessToken()).getStringClaim("grant_id");
        assertInvalidGrant(flow.exchange(code, "client_id", "web", "client_secret", "s3cret"));
        assertThat(flow.grants.isGrantRevoked(grantId)).isFalse();
    }

    @Test
    void code_is_bound_to_client_redirect_uri_verifier_and_time() {
        assertInvalidGrant(flow.exchange(flow.login(Flow.request()).get("code"),
                "client_id", "web", "client_secret", "s3cret"));
        assertInvalidGrant(flow.exchange(code(), "redirect_uri", "https://evil.example.com/"));
        assertInvalidGrant(flow.exchange(code(), "redirect_uri", null));
        assertInvalidGrant(flow.exchange(code(), "code_verifier", null));
        assertInvalidGrant(flow.exchange(code(), "code_verifier", "x".repeat(43)));
        assertInvalidGrant(flow.exchange("made-up"));
        String late = code();
        flow.clock.advance(Duration.ofMinutes(1));
        assertInvalidGrant(flow.exchange(late));
    }

    /** A new code from the existing session. */
    private String code() {
        return Flow.redirectParams(flow.authorize(Flow.request())).get("code");
    }

    @Test
    void failed_attempt_burns_the_code() {
        String code = flow.login(Flow.request()).get("code");
        assertInvalidGrant(flow.exchange(code, "code_verifier", "x".repeat(43)));
        assertInvalidGrant(flow.exchange(code));
    }

    @Test
    void verifier_without_challenge_is_a_downgrade_attempt() {
        String code = flow.login(Flow.request("client_id", "web", "code_challenge", null,
                "code_challenge_method", null)).get("code");
        assertInvalidGrant(flow.exchange(code, "client_id", "web", "client_secret", "s3cret"));
    }

    @Test
    void token_request_problems_are_reported_precisely() {
        assertThat(((TokenResult.Error) flow.exchange("x", "code", null)).error()).isEqualTo(OAuthError.INVALID_REQUEST);
        assertThat(((TokenResult.Error) flow.exchange("x", "client_id", "machine", "client_secret", "s3cret")).error())
                .isEqualTo(OAuthError.UNAUTHORIZED_CLIENT);
        assertThat(((TokenResult.Error) flow.exchange("x", "client_id", "web")).error())
                .isEqualTo(OAuthError.INVALID_CLIENT);
        assertThat(((TokenResult.Error) flow.exchange("x", "client_secret", "guess")).error())
                .isEqualTo(OAuthError.INVALID_CLIENT);
    }

    @Test
    void user_disabled_after_login_gets_nothing() {
        String code = flow.login(Flow.request()).get("code");
        flow.users.save(new User("sub-alice", "alice", null, false, Map.of()));
        assertInvalidGrant(flow.exchange(code));
        // The session is dead too: the user is asked to log in again.
        assertThat(((AuthorizeResult.Redirect) flow.authorize(Flow.request())).location()).endsWith("/login");
    }

    @Test
    void wrong_credentials_show_the_same_error_for_known_unknown_and_disabled_users() {
        flow.users.save(new User("sub-bob", "bob", flow.passwords.hash("pw"), false, Map.of()));
        flow.authorize(Flow.request());
        for (String[] attempt : new String[][]{{"alice", "wrong"}, {"nobody", "x"}, {"bob", "pw"}, {"alice", ""},
                {"alice", "x".repeat(2000)}}) {
            var page = (AuthorizeResult.Page) flow.submit("username", attempt[0], "password", attempt[1]);
            assertThat(page.view().error()).isEqualTo("invalid_credentials");
            assertThat(page.view().model()).containsEntry("username", attempt[0]);
        }
        assertThat(Flow.redirectParams(flow.submit("username", "alice", "password", "wonderland"))).containsKey("code");
    }

    @Test
    void login_hint_prefills_the_form() {
        flow.authorize(Flow.request("login_hint", "alice"));
        assertThat(((AuthorizeResult.Page) flow.resume()).view().model()).containsEntry("username", "alice");
    }

    @Test
    void session_gives_single_sign_on_until_it_expires() {
        flow.login(Flow.request());
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("prompt", "none")))).containsKey("code");
        flow.clock.advance(Duration.ofHours(8));
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("prompt", "none"))))
                .containsEntry("error", "login_required");
    }

    @Test
    void client_can_demand_a_fresh_login() throws Exception {
        flow.login(Flow.request());
        flow.clock.advance(Duration.ofSeconds(100));
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("max_age", "100")))).containsKey("code");
        for (String[] p : new String[][]{{"prompt", "login"}, {"prompt", "select_account"}, {"max_age", "99"},
                {"max_age", "0"}}) {
            assertThat(((AuthorizeResult.Redirect) flow.authorize(Flow.request(p))).location()).endsWith("/login");
        }
        String code = Flow.redirectParams(flow.submit("username", "alice", "password", "wonderland")).get("code");
        assertThat(Flow.claims(success(flow.exchange(code)).idToken()).getDateClaim("auth_time"))
                .isEqualTo(Date.from(flow.clock.now));
    }

    @Test
    void id_token_hint_must_name_the_logged_in_user() {
        flow.users.register("sub-bob", "bob", "builder", Map.of());
        String idToken = success(flow.exchange(flow.login(Flow.request()).get("code"))).idToken();
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("prompt", "none", "id_token_hint", idToken))))
                .containsKey("code");
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("prompt", "none", "id_token_hint", "garbage"))))
                .containsEntry("error", "login_required");

        flow.authorize(Flow.request("prompt", "login"));
        flow.submit("username", "bob", "password", "builder");
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("prompt", "none", "id_token_hint", idToken))))
                .containsEntry("error", "login_required");
        flow.authorize(Flow.request("id_token_hint", idToken));
        assertThat(Flow.redirectParams(flow.submit("username", "bob", "password", "builder")))
                .containsEntry("error", "login_required");
    }

    @Test
    void form_without_the_right_csrf_token_is_rejected() {
        flow.authorize(Flow.request());
        BrowserState victim = flow.browser;
        for (Map<String, String> form : java.util.List.of(
                Map.of("username", "alice", "password", "wonderland"),
                Map.of("username", "alice", "password", "wonderland", InteractionView.CSRF_FIELD, "forged"))) {
            flow.browser = victim;
            assertThat(flow.submitRaw(form)).isInstanceOf(AuthorizeResult.Failure.class);
        }
    }

    @Test
    void expired_missing_or_foreign_state_is_rejected() {
        assertThat(flow.resume()).isInstanceOf(AuthorizeResult.Failure.class);
        assertThat(flow.callback("password", Map.of("code", "x"))).isInstanceOf(AuthorizeResult.Failure.class);

        flow.authorize(Flow.request());
        BrowserState started = flow.browser;
        // A login that is not waiting for an external party accepts no callback.
        assertThat(flow.callback("password", Map.of("username", "alice", "password", "wonderland")))
                .isInstanceOfSatisfying(AuthorizeResult.Page.class, p -> assertThat(p.view().error()).isNull());
        assertThat(flow.browser.session()).isNull();
        flow.browser = started;
        flow.clock.advance(Duration.ofMinutes(15));
        assertThat(flow.resume()).isInstanceOf(AuthorizeResult.Failure.class);
    }

    @Test
    void session_and_interaction_values_are_not_interchangeable_or_forgeable() {
        flow.authorize(Flow.request());
        String interaction = flow.browser.interaction();
        flow.submit("username", "alice", "password", "wonderland");
        String session = flow.browser.session();

        for (String forged : new String[]{interaction, session.substring(0, session.length() - 4) + "AAAA", "x.y",
                new Flow().login(Flow.request()).toString()}) {
            flow.browser = new BrowserState(forged, null);
            assertThat(Flow.redirectParams(flow.authorize(Flow.request("prompt", "none"))))
                    .containsEntry("error", "login_required");
        }
        flow.browser = new BrowserState(null, session);
        assertThat(flow.resume()).isInstanceOf(AuthorizeResult.Failure.class);
    }

    @Test
    void cookie_key_rotation_keeps_sessions_alive() {
        flow.login(Flow.request());
        flow.cookieKeys.rotate();
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("prompt", "none")))).containsKey("code");
    }

    private UserInfoResult userInfo(TokenResponse tokens) {
        return flow.engine.userInfo(tokens.accessToken());
    }

    private void assertInvalidToken(String token) {
        assertThat(flow.engine.userInfo(token)).isInstanceOfSatisfying(UserInfoResult.Error.class,
                e -> assertThat(e.error()).isEqualTo(OAuthError.INVALID_TOKEN));
    }

    @Test
    void userinfo_releases_the_claims_of_granted_scopes_only() {
        flow.users.save(new User("sub-alice", "alice", flow.passwords.hash("wonderland"), true, Map.of(
                "sub", "spoofed", "email", "a@example.com", "email_verified", false, "name", "Alice")));
        TokenResponse tokens = success(flow.exchange(flow.login(Flow.request("scope", "openid email")).get("code")));
        assertThat(((UserInfoResult.Success) userInfo(tokens)).claims()).containsExactlyInAnyOrderEntriesOf(Map.of(
                "sub", "sub-alice", "email", "a@example.com", "email_verified", false));
    }

    @Test
    void custom_scope_releases_custom_claims() {
        Flow custom = new Flow(b -> b.scopeClaims(Map.of("read", java.util.Set.of("groups"))));
        custom.users.save(new User("sub-alice", "alice", custom.passwords.hash("wonderland"), true,
                Map.of("groups", java.util.List.of("admin"))));
        TokenResponse tokens = success(custom.exchange(custom.login(Flow.request("scope", "openid read")).get("code")));
        assertThat(((UserInfoResult.Success) custom.engine.userInfo(tokens.accessToken())).claims())
                .containsEntry("groups", java.util.List.of("admin"));
        assertThat(custom.engine.discovery().claimsSupported()).contains("groups");
    }

    @Test
    void userinfo_rejects_tokens_that_are_not_live_access_tokens_of_a_user() {
        String code = flow.login(Flow.request()).get("code");
        TokenResponse tokens = success(flow.exchange(code));
        assertInvalidToken(tokens.idToken());
        assertInvalidToken(new Flow().login(Flow.request()).get("code"));
        assertInvalidToken(tokens.accessToken().substring(0, tokens.accessToken().length() - 6) + "AAAAAA");
        // Replaying the code revokes the token.
        flow.exchange(code);
        assertInvalidToken(tokens.accessToken());

        TokenResponse fresh = success(flow.exchange(code()));
        assertThat(userInfo(fresh)).isInstanceOf(UserInfoResult.Success.class);
        flow.clock.advance(Duration.ofHours(1));
        assertInvalidToken(fresh.accessToken());

        TokenResponse disabled = success(flow.exchange(code()));
        flow.users.save(new User("sub-alice", "alice", null, false, Map.of()));
        assertInvalidToken(disabled.accessToken());
    }

    @Test
    void userinfo_rejects_tokens_of_a_client_acting_for_itself() {
        Flow machines = new Flow(b -> { });
        machines.clients.registerHashed(io.tokido.identity.client.RegisteredClient.builder("m").secretHash("stub:s")
                .grantTypes("client_credentials").scopes("openid").build());
        TokenResponse tokens = success(machines.engine.token(null, Map.of("grant_type", "client_credentials",
                "client_id", "m", "client_secret", "s", "scope", "openid")));
        assertThat(machines.engine.userInfo(tokens.accessToken())).isInstanceOf(UserInfoResult.Error.class);
    }

    @Test
    void discovery_advertises_the_flow() {
        assertThat(flow.engine.discoveryJson()).contains("\"code_challenge_methods_supported\":[\"S256\"]",
                "\"authorization_code\"", "\"authorization_response_iss_parameter_supported\":true", "\"none\"");
        assertThat(flow.engine.discovery().scopesSupported())
                .containsExactly("openid", "offline_access", "address", "email", "phone", "profile");
    }

    @Test
    void incomplete_wiring_names_what_is_missing() {
        assertThatIllegalStateException().isThrownBy(() -> new Flow(b -> b.grantStore(null)))
                .withMessageContaining("missing: grantStore");
    }

    @Test
    void browser_state_does_not_print_credentials() {
        assertThat(new BrowserState("secret", null).toString()).isEqualTo("BrowserState[session=true, interaction=false]");
    }
}
