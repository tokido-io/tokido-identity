package io.tokido.identity.engine.authorize;

import io.tokido.identity.authn.InteractionView;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.engine.grant.TokenResult;
import io.tokido.identity.event.EventListener;
import io.tokido.identity.event.IdentityEvent;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** OpenID Connect RP-Initiated Logout 1.0. */
class LogoutTest {

    private static final String BYE = "https://app.example.com/bye";

    private final List<IdentityEvent> events = new ArrayList<>();
    private final Flow flow = new Flow(b -> b.register((EventListener) events::add));
    private TokenResult.Success tokens;

    @BeforeEach
    void login() {
        flow.clients.registerHashed(RegisteredClient.builder("spa").redirectUris(Flow.CB)
                .postLogoutRedirectUris(BYE, BYE + "?x=1").grantTypes("authorization_code").scopes("openid").build());
        tokens = (TokenResult.Success) flow.exchange(flow.login(Flow.request()).get("code"));
        events.clear();
    }

    private String idToken() {
        return tokens.response().idToken();
    }

    private AuthorizeResult logout(boolean post, Map<String, String> params) {
        AuthorizeResult result = flow.engine.authorization().orElseThrow().logout(params, Set.of(), post, flow.browser);
        flow.browser = result.browser();
        return result;
    }

    private static InteractionView view(AuthorizeResult result) {
        return ((AuthorizeResult.Page) result).view();
    }

    private boolean loggedIn() {
        return Flow.redirectParams(flow.authorize(Flow.request("prompt", "none"))).containsKey("code");
    }

    @Test
    void an_id_token_of_the_user_ends_the_session_at_once() {
        flow.clock.advance(Duration.ofHours(1)); // the ID token has expired by now
        AuthorizeResult result = logout(false, Map.of("id_token_hint", idToken(), "post_logout_redirect_uri",
                BYE + "?x=1", "state", "a&b"));
        assertThat(((AuthorizeResult.Redirect) result).location()).isEqualTo(BYE + "?x=1&state=a%26b");
        assertThat(flow.browser).isEqualTo(BrowserState.EMPTY);
        assertThat(loggedIn()).isFalse();
        assertThat(events).containsExactly(new IdentityEvent.LoggedOut(flow.clock.now, "spa", "sub-alice"));
    }

    @Test
    void without_a_redirect_uri_the_user_sees_a_page() {
        assertThat(view(logout(false, Map.of("id_token_hint", idToken()))).name()).isEqualTo("logged_out");
        assertThat(loggedIn()).isFalse();
    }

    @Test
    void anything_unproven_must_be_confirmed_and_is_then_done() {
        InteractionView page = view(logout(false, Map.of("client_id", "spa", "post_logout_redirect_uri", BYE)));
        assertThat(page.name()).isEqualTo("logout");
        assertThat(page.client().clientId()).isEqualTo("spa");
        assertThat(loggedIn()).isTrue();
        AuthorizeResult done = logout(true, Map.of(InteractionView.CSRF_FIELD, page.csrfToken()));
        assertThat(((AuthorizeResult.Redirect) done).location()).isEqualTo(BYE);
        assertThat(loggedIn()).isFalse();
    }

    @Test
    void users_are_never_sent_to_an_unregistered_address() {
        String forged = idToken().substring(0, idToken().lastIndexOf('.') + 1) + "AAAA";
        for (Map<String, String> params : List.of(
                Map.of("id_token_hint", idToken(), "post_logout_redirect_uri", "https://evil.example.com"),
                Map.of("id_token_hint", idToken(), "post_logout_redirect_uri", BYE + "?y=2"),
                Map.of("id_token_hint", forged, "post_logout_redirect_uri", BYE),
                Map.of("id_token_hint", tokens.response().accessToken(), "post_logout_redirect_uri", BYE),
                Map.of("client_id", "nobody", "post_logout_redirect_uri", BYE),
                Map.of("post_logout_redirect_uri", BYE))) {
            InteractionView page = view(logout(false, params));
            assertThat(page.name()).as("%s", params).isEqualTo("logout");
            assertThat(loggedIn()).isTrue();
            BrowserState before = flow.browser;
            assertThat(view(logout(true, Map.of(InteractionView.CSRF_FIELD, page.csrfToken()))).name())
                    .isEqualTo("logged_out");
            flow.browser = before;
        }
    }

    @Test
    void a_confirmation_works_only_for_the_session_it_was_shown_for() {
        String alices = view(logout(false, Map.of())).csrfToken();
        flow.users.register("sub-bob", "bob", "builder", Map.of());
        flow.browser = BrowserState.EMPTY;
        flow.authorize(Flow.request());
        flow.submit("username", "bob", "password", "builder");
        for (String token : List.of(alices, "junk", "")) {
            assertThat(logout(true, Map.of(InteractionView.CSRF_FIELD, token)))
                    .isInstanceOf(AuthorizeResult.Failure.class);
            assertThat(loggedIn()).isTrue();
        }
        // An ID token of somebody else proves nothing either.
        assertThat(view(logout(false, Map.of("id_token_hint", idToken()))).name()).isEqualTo("logout");

        String expired = view(logout(false, Map.of())).csrfToken();
        flow.clock.advance(Duration.ofMinutes(16));
        assertThat(logout(true, Map.of(InteractionView.CSRF_FIELD, expired)))
                .isInstanceOf(AuthorizeResult.Failure.class);
        assertThat(loggedIn()).isTrue();
    }

    @Test
    void contradictory_requests_are_errors() {
        assertThat(logout(false, Map.of("id_token_hint", idToken(), "client_id", "web")))
                .isInstanceOf(AuthorizeResult.Failure.class);
        assertThat(flow.engine.authorization().orElseThrow().logout(Map.of(), Set.of("state"), false, flow.browser))
                .isInstanceOf(AuthorizeResult.Failure.class);
        assertThat(loggedIn()).isTrue();
    }

    @Test
    void a_post_from_another_site_is_retried_with_cookies() {
        BrowserState withCookies = flow.browser;
        flow.browser = BrowserState.EMPTY;
        AuthorizeResult result = logout(true, Map.of("id_token_hint", idToken(), "state", "s", "x\r\ny", "z"));
        assertThat(((AuthorizeResult.Redirect) result).location())
                .isEqualTo("https://idp.example.com/end_session?id_token_hint=" + idToken() + "&state=s");
        flow.browser = withCookies;
        assertThat(loggedIn()).isTrue();
    }

    @Test
    void logging_out_twice_is_fine() {
        Map<String, String> params = Map.of("id_token_hint", idToken(), "post_logout_redirect_uri", BYE);
        logout(false, params);
        assertThat(((AuthorizeResult.Redirect) logout(false, params)).location()).isEqualTo(BYE);
        assertThat(events).hasSize(1);
    }
}
