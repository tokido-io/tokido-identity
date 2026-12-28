package io.tokido.identity.engine.authorize;

import io.tokido.identity.authn.AuthnContext;
import io.tokido.identity.authn.AuthnResult;
import io.tokido.identity.authn.AuthnStep;
import io.tokido.identity.authn.Authentication;
import io.tokido.identity.engine.authn.Pbkdf2PasswordHasher;
import io.tokido.identity.engine.grant.TokenResult;
import io.tokido.identity.engine.userinfo.UserInfoResult;
import io.tokido.identity.event.EventListener;
import io.tokido.identity.event.IdentityEvent;
import io.tokido.identity.grant.TokenResponse;
import io.tokido.identity.user.PasswordHasher;
import io.tokido.identity.user.User;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** When a login stops counting, and when it is not enough. */
class LoginLifetimeTest {

    private static final Map<String, String> OFFLINE = Flow.request("scope", "openid offline_access");

    private static final PasswordHasher FAST = new Pbkdf2PasswordHasher(1000);

    private static User alice(Flow flow) {
        return flow.users.findBySubject("sub-alice").orElseThrow();
    }

    private static TokenResponse tokens(Flow flow, Map<String, String> login) {
        return ((TokenResult.Success) flow.exchange(login.get("code"))).response();
    }

    private static Map<String, String> silent(Flow flow) {
        return Flow.redirectParams(flow.authorize(Flow.request("prompt", "none")));
    }

    @Test
    void a_reset_in_the_same_second_ends_the_login() {
        Flow flow = new Flow();
        flow.clock.advance(Duration.ofMillis(100));
        TokenResponse old = tokens(flow, flow.login(OFFLINE));
        String code = Flow.redirectParams(flow.authorize(Flow.request())).get("code");
        flow.clock.advance(Duration.ofMillis(800));
        flow.users.save(alice(flow).withPassword(alice(flow).passwordHash(), flow.clock.now));

        assertThat(silent(flow)).containsEntry("error", "login_required");
        assertThat(flow.exchange(code)).isInstanceOf(TokenResult.Error.class);
        assertThat(flow.refresh(old.refreshToken())).isInstanceOf(TokenResult.Error.class);
        assertThat(flow.engine.userInfo(old.accessToken())).isInstanceOf(UserInfoResult.Error.class);

        // A login right after the reset, still in that second, works everywhere.
        TokenResponse fresh = tokens(flow, flow.login(OFFLINE));
        assertThat(flow.engine.userInfo(fresh.accessToken())).isInstanceOf(UserInfoResult.Success.class);
        assertThat(flow.refresh(fresh.refreshToken())).isInstanceOf(TokenResult.Success.class);
        assertThat(silent(flow)).containsKey("code");
    }

    @Test
    void a_reset_while_the_old_password_is_being_checked_ends_that_login() {
        Flow[] flow = new Flow[1];
        PasswordHasher slow = new PasswordHasher() {
            @Override public String hash(String password) {
                return FAST.hash(password);
            }

            @Override public boolean matches(String password, String hash) {
                boolean matches = FAST.matches(password, hash);
                flow[0].clock.advance(Duration.ofMillis(300));
                flow[0].users.save(alice(flow[0]).withPassword(hash, flow[0].clock.now));
                flow[0].clock.advance(Duration.ofMillis(300));
                return matches;
            }
        };
        flow[0] = new Flow(b -> b.passwordHasher(slow));
        flow[0].authorize(Flow.request());
        assertThat(((AuthorizeResult.Page) flow[0].submit("username", "alice", "password", "wonderland")).view().error())
                .isEqualTo("invalid_credentials");
        assertThat(silent(flow[0])).containsEntry("error", "login_required");
    }

    @Test
    void a_session_used_just_before_a_reset_is_committed_ends_with_it() {
        Flow flow = new Flow();
        flow.login(OFFLINE);
        flow.clock.advance(Duration.ofMinutes(1));
        User reset = alice(flow).withPassword(alice(flow).passwordHash(), flow.clock.now);
        flow.clock.advance(Duration.ofMillis(5));
        String code = Flow.redirectParams(flow.authorize(OFFLINE)).get("code"); // still sees the old row
        flow.authorize(Flow.request("client_id", "partner", "scope", "openid"));
        flow.users.save(reset);
        assertThat(flow.exchange(code)).isInstanceOf(TokenResult.Error.class);
        assertThat(flow.submit("consent", "allow")).isInstanceOfSatisfying(AuthorizeResult.Page.class,
                page -> assertThat(page.view().name()).isEqualTo("login"));
    }

    @Test
    void a_user_disabled_during_the_login_is_reported() {
        List<IdentityEvent> events = new ArrayList<>();
        Flow[] flow = new Flow[1];
        AuthnStep blocking = new Otp(ctx -> {
            flow[0].users.save(alice(flow[0]).disabled(flow[0].clock.now));
            return false;
        });
        flow[0] = new Flow(b -> b.register(blocking).register((EventListener) events::add));
        assertThat(flow[0].login(Flow.request())).containsEntry("error", "access_denied");
        assertThat(events).hasSize(1).first().isInstanceOfSatisfying(IdentityEvent.LoginFailed.class,
                e -> assertThat(e.reason()).isEqualTo("user_unavailable"));
    }

    @Test
    void a_step_can_make_the_user_change_the_password() {
        Flow[] flow = new Flow[1];
        AuthnStep change = new AuthnStep() {
            @Override public String id() {
                return "change";
            }

            @Override public AuthnResult authenticate(AuthnContext ctx) {
                if (ctx.authentication() == null) {
                    return new AuthnResult.Skip();
                }
                if (ctx.input().containsKey("continue")) {
                    return new AuthnResult.Success(ctx.authentication());
                }
                if (!ctx.input().containsKey("new")) {
                    return new AuthnResult.Prompt("change", null);
                }
                flow[0].clock.advance(Duration.ofMillis(300)); // hashing takes a while
                flow[0].users.save(alice(flow[0]).withPassword(FAST.hash(ctx.input().get("new")), ctx.now()));
                return new AuthnResult.Prompt("changed", null);
            }
        };
        flow[0] = new Flow(b -> b.register(change));
        flow[0].authorize(OFFLINE);
        flow[0].submit("username", "alice", "password", "wonderland");
        flow[0].clock.advance(Duration.ofSeconds(30));
        flow[0].submit("new", "x");
        flow[0].clock.advance(Duration.ofSeconds(5));
        TokenResponse tokens = tokens(flow[0], Flow.redirectParams(flow[0].submit("continue", "")));
        assertThat(flow[0].engine.userInfo(tokens.accessToken())).isInstanceOf(UserInfoResult.Success.class);
        assertThat(silent(flow[0])).containsKey("code");
    }

    @Test
    void a_disabled_user_stays_logged_out_after_being_enabled() {
        Flow flow = new Flow();
        TokenResponse old = tokens(flow, flow.login(OFFLINE));
        flow.clock.advance(Duration.ofMinutes(1));
        User disabled = alice(flow).disabled(flow.clock.now);
        assertThat(disabled.enabled()).isFalse();
        flow.users.save(new User(disabled.subject(), disabled.username(), disabled.passwordHash(), true,
                disabled.loginsValidFrom(), disabled.claims()));
        assertThat(silent(flow)).containsEntry("error", "login_required");
        assertThat(flow.refresh(old.refreshToken())).isInstanceOf(TokenResult.Error.class);
    }

    @Test
    void a_step_can_refuse_a_session_that_never_went_through_it() {
        Flow flow = new Flow(b -> b.register(new Otp(ctx -> ctx.client().clientId().equals("partner"))));
        assertThat(flow.login(Flow.request())).containsKey("code");
        assertThat(silent(flow)).containsKey("code");

        Map<String, String> partner = Flow.request("client_id", "partner");
        assertThat(Flow.redirectParams(flow.authorize(Flow.request("client_id", "partner", "prompt", "none"))))
                .containsEntry("error", "login_required");
        flow.authorize(partner);
        assertThat(((AuthorizeResult.Page) flow.submit("username", "alice", "password", "wonderland")).view().name())
                .isEqualTo("otp");
        flow.submit("otp", "1");
        assertThat(Flow.redirectParams(flow.submit("consent", "allow"))).containsKey("code");
        assertThat(Flow.redirectParams(flow.authorize(partner))).containsKey("code");
    }

    /** A second factor for some clients, written the way the login guide shows. */
    private record Otp(java.util.function.Predicate<AuthnContext> needed) implements AuthnStep {
        @Override public String id() {
            return "otp";
        }

        @Override public boolean acceptsSession(AuthnContext ctx) {
            return !needed.test(ctx) || ctx.authentication().amr().contains("otp");
        }

        @Override public AuthnResult authenticate(AuthnContext ctx) {
            if (ctx.authentication() == null || !needed.test(ctx)) {
                return new AuthnResult.Skip();
            }
            return ctx.input().containsKey("otp")
                    ? new AuthnResult.Success(new Authentication(ctx.authentication().subject(), ctx.now(), "2",
                            Set.of("pwd", "otp")))
                    : new AuthnResult.Prompt("otp", null);
        }
    }
}
