package io.tokido.identity.engine.authorize;

import io.tokido.identity.engine.grant.TokenResult;
import io.tokido.identity.engine.management.ManagementResult;
import io.tokido.identity.engine.management.TokenManagementEndpoint;
import io.tokido.identity.engine.userinfo.UserInfoResult;
import io.tokido.identity.event.EventListener;
import io.tokido.identity.event.IdentityEvent;
import io.tokido.identity.grant.OAuthError;
import io.tokido.identity.grant.TokenResponse;
import io.tokido.identity.user.User;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class TokenManagementTest {

    private final List<IdentityEvent> events = new ArrayList<>();
    private final Flow flow = new Flow(b -> b.register((EventListener) events::add));
    private final TokenManagementEndpoint endpoint = flow.engine.tokenManagement().orElseThrow();

    private TokenResponse login() {
        String code = flow.login(Flow.request("scope", "openid email offline_access")).get("code");
        return ((TokenResult.Success) flow.exchange(code)).response();
    }

    private Map<String, Object> introspect(String token) {
        return ((ManagementResult.Success) endpoint.introspect(null,
                Map.of("client_id", "web", "client_secret", "s3cret", "token", token))).body();
    }

    private void revoke(String token) {
        assertThat(endpoint.revoke(null, Map.of("client_id", "spa", "token", token)))
                .isEqualTo(new ManagementResult.Success(Map.of()));
    }

    private static void assertError(ManagementResult result, OAuthError error) {
        assertThat(result).isInstanceOfSatisfying(ManagementResult.Failure.class,
                f -> assertThat(f.error().error()).isEqualTo(error));
    }

    @Test
    void active_token_is_described() {
        assertThat(introspect(login().accessToken())).containsEntry("active", true)
                .containsEntry("client_id", "spa").containsEntry("sub", "sub-alice")
                .containsEntry("scope", "email offline_access openid").containsEntry("token_type", "Bearer")
                .containsKeys("exp", "iat", "jti", "aud", "iss");
    }

    @Test
    void everything_else_is_just_inactive() {
        TokenResponse tokens = login();
        for (String token : List.of("junk", tokens.idToken(), tokens.refreshToken())) {
            assertThat(introspect(token)).isEqualTo(Map.of("active", false));
        }
        flow.users.save(new User("sub-alice", "alice", null, false, Map.of()));
        assertThat(introspect(tokens.accessToken())).isEqualTo(Map.of("active", false));
    }

    @Test
    void expired_token_is_inactive() {
        String token = login().accessToken();
        flow.clock.advance(Duration.ofHours(2));
        assertThat(introspect(token)).isEqualTo(Map.of("active", false));
    }

    @Test
    void introspection_needs_a_secret() {
        assertError(endpoint.introspect(null, Map.of("client_id", "spa", "token", "x")), OAuthError.INVALID_CLIENT);
        assertError(endpoint.introspect(null, Map.of("client_id", "web", "client_secret", "guess", "token", "x")),
                OAuthError.INVALID_CLIENT);
        assertError(endpoint.introspect(null, Map.of("client_id", "web", "client_secret", "s3cret")),
                OAuthError.INVALID_REQUEST);
        assertThat(events).hasSize(3).allMatch(IdentityEvent.TokenRefused.class::isInstance);
    }

    @Test
    void revoking_an_access_token_ends_only_that_token() {
        TokenResponse tokens = login();
        revoke(tokens.accessToken());
        assertThat(introspect(tokens.accessToken())).isEqualTo(Map.of("active", false));
        assertThat(flow.engine.userInfo(tokens.accessToken())).isInstanceOf(UserInfoResult.Error.class);
        assertThat(flow.refresh(tokens.refreshToken())).isInstanceOf(TokenResult.Success.class);
        assertThat(events).contains(new IdentityEvent.TokenRevoked(flow.clock.now, "spa", "sub-alice",
                "access_token"));
    }

    @Test
    void revoking_a_refresh_token_ends_the_login() {
        TokenResponse tokens = login();
        revoke(tokens.refreshToken());
        assertThat(introspect(tokens.accessToken())).isEqualTo(Map.of("active", false));
        assertThat(flow.refresh(tokens.refreshToken())).isInstanceOf(TokenResult.Error.class);
    }

    @Test
    void a_client_can_revoke_only_its_own_tokens() {
        TokenResponse tokens = login();
        for (String token : List.of(tokens.accessToken(), tokens.refreshToken())) {
            assertError(endpoint.revoke(null, Map.of("client_id", "partner", "token", token)),
                    OAuthError.INVALID_GRANT);
        }
        assertThat(introspect(tokens.accessToken())).containsEntry("active", true);
        revoke("unknown");
    }
}
