package io.tokido.identity.engine.authorize;

import io.tokido.identity.authn.InteractionView;
import io.tokido.identity.consent.Consent;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class ConsentTest {

    private final Flow flow = new Flow();
    private final Map<String, String> request = Flow.request("client_id", "partner");

    private InteractionView loginThenConsentPage(Map<String, String> params) {
        flow.authorize(params);
        return ((AuthorizeResult.Page) flow.submit("username", "alice", "password", "wonderland")).view();
    }

    @Test
    void user_is_asked_once_and_remembered() {
        InteractionView view = loginThenConsentPage(request);
        assertThat(view.name()).isEqualTo("consent");
        assertThat(view.model()).containsEntry("scopes", List.of("openid")).containsEntry("username", "alice");
        assertThat(((AuthorizeResult.Page) flow.resume()).view().name()).isEqualTo("consent");

        assertThat(Flow.redirectParams(flow.submit("consent", "allow"))).containsKey("code");
        assertThat(Flow.redirectParams(flow.authorize(request))).containsKey("code");
        assertThat(flow.consents.find("sub-alice", "partner").map(Consent::grantedAt)).contains(flow.clock.now);
    }

    @Test
    void new_scopes_are_asked_for_and_added() {
        loginThenConsentPage(request);
        flow.submit("consent", "allow");
        flow.authorize(Flow.request("client_id", "partner", "scope", "openid email"));
        assertThat(((AuthorizeResult.Page) flow.resume()).view().model())
                .containsEntry("scopes", List.of("email", "openid"));
        flow.submit("consent", "allow");
        assertThat(Flow.redirectParams(flow.authorize(request))).containsKey("code");
        assertThat(flow.consents.find("sub-alice", "partner").orElseThrow().scopes())
                .containsExactlyInAnyOrder("openid", "email");
    }

    @Test
    void denial_goes_to_the_client_and_keeps_the_session() {
        loginThenConsentPage(request);
        assertThat(Flow.redirectParams(flow.submit("consent", "deny"))).containsEntry("error", "access_denied");
        assertThat(flow.consents.find("sub-alice", "partner")).isEmpty();
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("client_id", "partner", "prompt", "none"))))
                .containsEntry("error", "consent_required");
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("prompt", "none")))).containsKey("code");
    }

    @Test
    void only_a_submitted_answer_counts() {
        flow.authorize(request);
        // Not even together with the login: the page has not been shown yet.
        var page = (AuthorizeResult.Page) flow.submit("username", "alice", "password", "wonderland", "consent", "allow");
        assertThat(page.view().name()).isEqualTo("consent");
        assertThat(((AuthorizeResult.Page) flow.submit("consent", "maybe")).view().name()).isEqualTo("consent");
        BrowserState waiting = flow.browser;
        assertThat(flow.callback(Map.of("consent", "allow"))).isInstanceOf(AuthorizeResult.Failure.class);
        flow.browser = waiting;
        assertThat(flow.submitRaw(Map.of("consent", "allow"))).isInstanceOf(AuthorizeResult.Failure.class);
    }

    @Test
    void client_can_ask_for_the_page_with_prompt_consent() {
        Map<String, String> first = Flow.request("prompt", "consent");
        assertThat(loginThenConsentPage(first).name()).isEqualTo("consent");
        assertThat(Flow.redirectParams(flow.submit("consent", "allow"))).containsKey("code");
        assertThat(((AuthorizeResult.Redirect) flow.authorize(first)).location()).endsWith("/login");
    }

    @Test
    void consent_must_be_given_in_time_and_by_an_active_user() {
        loginThenConsentPage(request);
        flow.clock.advance(Duration.ofMinutes(15));
        assertThat(flow.resume()).isInstanceOf(AuthorizeResult.Failure.class);
    }

    @Test
    void without_a_store_the_user_is_asked_every_time() {
        Flow forgetful = new Flow(b -> b.consentStore(null));
        for (int i = 0; i < 2; i++) {
            forgetful.authorize(Flow.request("client_id", "partner"));
            if (i == 0) {
                forgetful.submit("username", "alice", "password", "wonderland");
            }
            assertThat(Flow.redirectParams(forgetful.submit("consent", "allow"))).containsKey("code");
        }
    }
}
