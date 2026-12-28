package io.tokido.identity.engine.authorize;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** Validation of the authorization request, and where each error is reported. */
class AuthorizationRequestTest {

    private final Flow flow = new Flow();

    private static void assertErrorPage(AuthorizeResult result, String description) {
        assertThat(result).isInstanceOfSatisfying(AuthorizeResult.Failure.class, f -> {
            assertThat(f.view().error()).isEqualTo("invalid_request");
            assertThat(f.view().model().get("description").toString()).contains(description);
        });
    }

    @Test
    void valid_request_leads_to_the_login_page() {
        assertThat(flow.authorize(Flow.request())).isInstanceOfSatisfying(AuthorizeResult.Redirect.class,
                r -> assertThat(r.location()).isEqualTo("https://idp.example.com/login"));
        assertThat(flow.resume()).isInstanceOfSatisfying(AuthorizeResult.Page.class, p -> {
            assertThat(p.view().name()).isEqualTo("login");
            assertThat(p.view().action()).isEqualTo("https://idp.example.com/login");
            assertThat(p.view().client().clientId()).isEqualTo("spa");
        });
    }

    @Test
    void never_redirects_until_client_and_redirect_uri_are_verified() {
        assertErrorPage(flow.authorize(Flow.request("client_id", null)), "missing client_id");
        assertErrorPage(flow.authorize(Flow.request("client_id", "nope")), "unknown client_id");
        assertErrorPage(flow.authorize(Flow.request("redirect_uri", null)), "missing redirect_uri");
        assertErrorPage(flow.authorize(Flow.request("redirect_uri", Flow.CB + "/")), "not registered");
        assertErrorPage(flow.authorize(Flow.request("redirect_uri", Flow.CB + "?a=b")), "not registered");
        assertErrorPage(flow.engine.authorization().orElseThrow().authorize(Flow.request(), Set.of("redirect_uri"),
                BrowserState.EMPTY), "must not be repeated");
    }

    @ParameterizedTest
    @CsvSource(nullValues = "-", value = {
            "response_type,-,invalid_request",
            "response_type,token,unsupported_response_type",
            "response_mode,fragment,invalid_request",
            "scope,-,invalid_scope",
            "scope,openid admin,invalid_scope",
            "code_challenge,-,invalid_request",
            "code_challenge_method,plain,invalid_request",
            "code_challenge_method,-,invalid_request",
            "code_challenge,short,invalid_request",
            "prompt,none login,invalid_request",
            "prompt,bogus,invalid_request",
            "max_age,-1,invalid_request",
            "request,eyJ,request_not_supported",
            "request_uri,https://x,request_uri_not_supported",
            "registration,{},registration_not_supported",
            "prompt,none,login_required"})
    void other_errors_go_to_the_client_with_state_and_issuer(String name, String value, String error) {
        Map<String, String> params = Flow.redirectParams(flow.authorize(Flow.request(name, value)));
        assertThat(params).containsEntry("error", error).containsEntry("state", "st&te")
                .containsEntry("iss", "https://idp.example.com").doesNotContainKey("code");
        assertThat(flow.browser.interaction()).isNull();
    }

    @Test
    void repeated_parameter_is_rejected() {
        assertThat(Flow.redirectParams(flow.engine.authorization().orElseThrow().authorize(Flow.request(),
                Set.of("scope"), BrowserState.EMPTY))).containsEntry("error", "invalid_request")
                .containsKey("state");
        assertThat(Flow.redirectParams(flow.engine.authorization().orElseThrow().authorize(Flow.request(),
                Set.of("state"), BrowserState.EMPTY))).doesNotContainKey("state");
    }

    @Test
    void client_needs_the_authorization_code_grant() {
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("client_id", "machine", "scope", "read"))))
                .containsEntry("error", "unauthorized_client");
    }

    @Test
    void confidential_client_may_be_configured_to_work_without_pkce() {
        assertThat(flow.login(Flow.request("client_id", "web", "code_challenge", null,
                "code_challenge_method", null))).containsKey("code");
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("client_id", "web", "code_challenge", null))))
                .containsEntry("error", "invalid_request");
    }

    @Test
    void redirect_uri_query_is_preserved() {
        flow.authorize(Flow.request("client_id", "web", "redirect_uri", Flow.CB + "?x=1"));
        var redirect = (AuthorizeResult.Redirect) flow.submit("username", "alice", "password", "wonderland");
        assertThat(redirect.location()).startsWith(Flow.CB + "?x=1&code=").contains("&state=st%26te&iss=https%3A%2F%2F");
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://127.0.0.1:5123/native", "http://127.0.0.1/native"})
    void native_client_may_use_any_loopback_port(String uri) {
        assertThat(flow.login(Flow.request("redirect_uri", uri))).containsKey("code");
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://127.0.0.1:5123/other", "http://127.0.0.1:5123@evil.example/native",
            "http://127.0.0.1.evil.example:80/native", "http://127.0.0.1:5123/native#f", "http://localhost:5123/native"})
    void loopback_exception_covers_only_the_port(String uri) {
        assertErrorPage(flow.authorize(Flow.request("redirect_uri", uri)), "not registered");
    }

    @Test
    void oversized_request_is_refused_instead_of_losing_the_cookie() {
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("state", "x".repeat(4000)))))
                .containsEntry("error", "invalid_request");
    }
}
