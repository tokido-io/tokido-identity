package io.tokido.identity.engine.authorize;

import io.tokido.identity.authn.AuthnContext;
import io.tokido.identity.authn.AuthnResult;
import io.tokido.identity.authn.AuthnStep;
import io.tokido.identity.authn.Authentication;
import io.tokido.identity.authn.LoginOption;
import io.tokido.identity.engine.authn.PasswordAuthnStep;
import io.tokido.identity.engine.authn.Pbkdf2PasswordHasher;
import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/** Several steps in one login: second factors, external providers, denial. */
class AuthnPipelineTest {

    private static final Pbkdf2PasswordHasher HASHER = new Pbkdf2PasswordHasher(1000);
    private static final User ALICE =
            new User("sub-alice", "alice", HASHER.hash("wonderland"), true, Map.of());
    private static final PasswordAuthnStep PASSWORD = new PasswordAuthnStep(new UserStore() {
        @Override public Optional<User> findBySubject(String subject) {
            return Optional.of(ALICE);
        }

        @Override public Optional<User> findByUsername(String username) {
            return Optional.of(ALICE);
        }
    }, HASHER);

    private static AuthnStep step(String id, LoginOption option, Function<AuthnContext, AuthnResult> body) {
        return new AuthnStep() {
            @Override public String id() {
                return id;
            }

            @Override public AuthnResult authenticate(AuthnContext context) {
                return body.apply(context);
            }

            @Override public Optional<LoginOption> loginOption() {
                return Optional.ofNullable(option);
            }
        };
    }

    private static final AuthnStep OTP = step("otp", null, ctx -> {
        if (!ctx.input().containsKey("otp")) {
            return new AuthnResult.Prompt("otp", Map.of(), null, Map.of("tries", "0"));
        }
        assertThat(ctx.state()).containsEntry("tries", "0");
        return new AuthnResult.Success(new Authentication(ctx.authentication().subject(), ctx.now(), "2",
                Set.of("pwd", "otp")));
    });

    private static final AuthnStep UPSTREAM = step("up", new LoginOption("up", "Sign in with Up"), ctx -> {
        if ("s1".equals(ctx.state().get("state")) && "s1".equals(ctx.input().get("state"))) {
            return new AuthnResult.Success(new Authentication("sub-alice", ctx.now(), null, Set.of("fed")));
        }
        if (ctx.input().containsKey("fail")) {
            return new AuthnResult.Failed("federation_cancelled");
        }
        if ("up".equals(ctx.input().get(LoginOption.FIELD))) {
            return new AuthnResult.Redirect(URI.create("https://up.example.com/authorize"), Map.of("state", "s1"));
        }
        return new AuthnResult.Skip();
    });

    @Test
    void second_factor_runs_after_the_password_and_does_not_see_its_input() {
        Flow flow = new Flow(List.of(PASSWORD, OTP));
        flow.authorize(Flow.request());
        var otpPage = (AuthorizeResult.Page) flow.submit("username", "alice", "password", "wonderland", "otp", "1");
        assertThat(otpPage.view().name()).isEqualTo("otp");
        assertThat(flow.browser.session()).isNull();

        assertThat(Flow.redirectParams(flow.submit("otp", "123456"))).containsKey("code");
        assertThat(flow.browser.session()).isNotNull();
    }

    @Test
    void external_login_completes_through_the_callback_whatever_the_order() {
        for (List<AuthnStep> steps : List.of(List.of(UPSTREAM, PASSWORD), List.of(PASSWORD, UPSTREAM))) {
            externalLogin(new Flow(steps));
        }
    }

    private static void externalLogin(Flow flow) {
        flow.authorize(Flow.request());
        assertThat(((AuthorizeResult.Page) flow.resume()).view().loginOptions()).extracting(LoginOption::label)
                .containsExactly("Sign in with Up");
        assertThat(((AuthorizeResult.Redirect) flow.submit(LoginOption.FIELD, "up")).location())
                .isEqualTo("https://up.example.com/authorize");
        assertThat(Flow.redirectParams(flow.callback("up", Map.of("state", "s1")))).containsKey("code");
    }

    @Test
    void callback_parameters_reach_only_the_waiting_step() {
        Flow flow = new Flow(List.of(UPSTREAM, PASSWORD));
        flow.authorize(Flow.request());
        flow.submit(LoginOption.FIELD, "up");
        // Login CSRF: an attacker's link must not log the victim in through the password step.
        var result = flow.callback("up", Map.of("username", "alice", "password", "wonderland", "_csrf", "x"));
        assertThat(result).isInstanceOfSatisfying(AuthorizeResult.Page.class,
                p -> assertThat(p.view().error()).isNull());
        assertThat(flow.browser.session()).isNull();
    }

    @Test
    void failed_external_login_returns_to_the_login_page() {
        for (List<AuthnStep> steps : List.of(List.of(PASSWORD, UPSTREAM), List.of(UPSTREAM))) {
            Flow flow = new Flow(steps);
            flow.authorize(Flow.request());
            flow.submit(LoginOption.FIELD, "up");
            var page = (AuthorizeResult.Page) flow.callback("up", Map.of("fail", "1"));
            assertThat(page.view().name()).isEqualTo(steps.size() == 1 ? "login_options" : "login");
            assertThat(page.view().error()).isEqualTo("federation_cancelled");
            // Reloading the page repeats the callback, which is no longer expected.
            var reloaded = (AuthorizeResult.Page) flow.callback("up", Map.of("state", "s1"));
            assertThat(reloaded.view().error()).isNull();
            flow.submit(LoginOption.FIELD, "up");
            assertThat(Flow.redirectParams(flow.callback("up", Map.of("state", "s1")))).containsKey("code");
        }
    }

    @Test
    void callback_of_one_step_is_not_accepted_for_another() {
        Flow flow = new Flow(List.of(PASSWORD, UPSTREAM));
        flow.authorize(Flow.request());
        flow.submit(LoginOption.FIELD, "up");
        assertThat(flow.callback("password", Map.of("state", "s1"))).isInstanceOf(AuthorizeResult.Page.class);
    }

    @Test
    void user_cannot_pull_forward_a_step_that_is_not_a_login_option() {
        Flow flow = new Flow(List.of(PASSWORD, OTP));
        flow.authorize(Flow.request());
        var page = (AuthorizeResult.Page) flow.submit(LoginOption.FIELD, "otp", "otp", "1");
        assertThat(page.view().name()).isEqualTo("login");
    }

    @Test
    void second_factor_is_not_lost_when_it_comes_before_the_first() {
        AuthnStep otp = step("otp", null, ctx -> ctx.authentication() == null ? new AuthnResult.Skip()
                : OTP.authenticate(ctx));
        for (List<AuthnStep> steps : List.of(List.of(otp, PASSWORD), List.of(PASSWORD, otp))) {
            Flow flow = new Flow(steps);
            flow.authorize(Flow.request());
            var page = (AuthorizeResult.Page) flow.submit("username", "alice", "password", "wonderland");
            assertThat(page.view().name()).isEqualTo("otp");
            assertThat(Flow.redirectParams(flow.submit("otp", "1"))).containsKey("code");
        }
    }

    @Test
    void password_reset_restarts_a_half_finished_login() {
        Flow flow = new Flow(List.of(PASSWORD, OTP));
        flow.authorize(Flow.request());
        flow.submit("username", "alice", "password", "wonderland");
        flow.clock.advance(java.time.Duration.ofMinutes(1));
        flow.users.save(flow.users.findBySubject("sub-alice").orElseThrow().withPassword("x", flow.clock.now));
        assertThat(((AuthorizeResult.Page) flow.submit("otp", "1")).view().name()).isEqualTo("login");
        // A login after the reset is not affected.
        flow.submit("username", "alice", "password", "wonderland");
        assertThat(Flow.redirectParams(flow.submit("otp", "1"))).containsKey("code");
    }

    @Test
    void denial_is_reported_to_the_client() {
        Flow flow = new Flow(List.of(step("no", null, ctx -> new AuthnResult.Deny("blocked"))));
        assertThat(Flow.redirectParams(flow.authorize(Flow.request()))).containsEntry("error", "access_denied")
                .containsEntry("error_description", "blocked");
    }

    @Test
    void unknown_subject_is_denied() {
        Flow flow = new Flow(List.of(step("ghost", null,
                ctx -> new AuthnResult.Success(new Authentication("ghost", ctx.now(), null, Set.of())))));
        assertThat(Flow.redirectParams(flow.authorize(Flow.request()))).containsEntry("error", "access_denied");
    }

    @Test
    void step_failures_and_skip_only_pipelines_end_in_an_opaque_error() {
        for (AuthnStep broken : List.of(step("skip", null, ctx -> new AuthnResult.Skip()),
                step("boom", null, ctx -> {
                    throw new IllegalStateException("db password is hunter2");
                }))) {
            var failure = (AuthorizeResult.Failure) new Flow(List.of(broken)).authorize(Flow.request());
            assertThat(failure.view().error()).isEqualTo("server_error");
            assertThat(failure.view().model().toString()).doesNotContain("hunter2");
        }
    }

    @Test
    void step_ids_must_be_unique_and_present() {
        assertThatIllegalArgumentException().isThrownBy(() -> new Flow(List.of(OTP, OTP)));
        assertThatIllegalArgumentException().isThrownBy(() -> new Flow(List.of()));
        assertThatIllegalArgumentException().isThrownBy(() -> new Flow(List.of(step("a/b", null, null))));
    }
}
