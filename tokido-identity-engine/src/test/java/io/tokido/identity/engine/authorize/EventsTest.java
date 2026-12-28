package io.tokido.identity.engine.authorize;

import io.tokido.identity.authn.AuthnContext;
import io.tokido.identity.authn.AuthnResult;
import io.tokido.identity.authn.AuthnStep;
import io.tokido.identity.claims.ClaimsEnricher;
import io.tokido.identity.event.EventListener;
import io.tokido.identity.event.IdentityEvent;
import io.tokido.identity.grant.GrantContext;
import io.tokido.identity.grant.GrantHandler;
import io.tokido.identity.grant.OAuthError;
import io.tokido.identity.grant.TokenResponse;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class EventsTest {

    private final List<IdentityEvent> events = new ArrayList<>();
    private final EventListener recorder = events::add;
    private final Flow flow = new Flow(b -> b
            .register((EventListener) e -> {
                throw new IllegalStateException("broken listener");
            }).register(recorder));

    @Test
    void a_login_is_reported_from_first_attempt_to_theft() {
        flow.authorize(Flow.request());
        flow.submit("username", "alice", "password", "wrong");
        String code = Flow.redirectParams(flow.submit("username", "alice", "password", "wonderland")).get("code");
        flow.exchange(code);
        flow.authorize(Flow.request()); // single sign-on is not a login
        flow.exchange(code);

        assertThat(events).hasSize(5);
        assertThat(events.get(0)).isEqualTo(new IdentityEvent.LoginFailed(flow.clock.now, "spa", "password", null,
                "invalid_credentials"));
        assertThat(events.get(1)).isEqualTo(new IdentityEvent.LoginSucceeded(flow.clock.now, "spa", "sub-alice",
                Set.of("pwd")));
        assertThat(events.get(2)).isEqualTo(new IdentityEvent.TokenIssued(flow.clock.now, "spa",
                "authorization_code", Set.of("openid")));
        assertThat(events.get(3)).isInstanceOfSatisfying(IdentityEvent.ReuseDetected.class,
                e -> assertThat(e.subject()).isEqualTo("sub-alice"));
        assertThat(events.get(4)).isEqualTo(new IdentityEvent.TokenRefused(flow.clock.now, "spa",
                OAuthError.INVALID_GRANT));
    }

    @Test
    void failed_client_authentication_does_not_name_a_client() {
        flow.exchange("x", "client_id", "web", "client_secret", "guess");
        assertThat(events).containsExactly(new IdentityEvent.TokenRefused(flow.clock.now, null,
                OAuthError.INVALID_CLIENT));
    }

    @Test
    void consent_answers_are_reported() {
        flow.authorize(Flow.request("client_id", "partner"));
        flow.submit("username", "alice", "password", "wonderland");
        events.clear();
        flow.submit("consent", "deny");
        assertThat(events).containsExactly(new IdentityEvent.ConsentAnswered(flow.clock.now, "partner", "sub-alice",
                Set.of("openid"), false));
    }

    @Test
    void registered_plugins_extend_the_defaults() {
        GrantHandler custom = new GrantHandler() {
            @Override public String grantType() {
                return "urn:custom";
            }

            @Override public TokenResponse handle(GrantContext context) {
                return new TokenResponse("t", "Bearer", Duration.ofMinutes(1), Set.of());
            }
        };
        AuthnStep deny = new AuthnStep() {
            @Override public String id() {
                return "deny";
            }

            @Override public AuthnResult authenticate(AuthnContext context) {
                return new AuthnResult.Deny("not today");
            }
        };
        ClaimsEnricher enricher = context -> Map.of("tenant", "t1");
        Flow extended = new Flow(b -> b.register(custom).register(deny).register(enricher).register(recorder));
        assertThat(extended.engine.discovery().grantTypesSupported())
                .containsExactly("authorization_code", "client_credentials", "refresh_token", "urn:custom");
        // The password step still runs first.
        assertThat(extended.login(Flow.request())).containsEntry("error_description", "not today");
        assertThat(events).containsExactly(new IdentityEvent.LoginFailed(extended.clock.now, "spa", "deny",
                "sub-alice", "not today"));
        assertThatIllegalArgumentException().isThrownBy(() -> new Flow(b -> b.register(custom).register(custom)));
    }
}
