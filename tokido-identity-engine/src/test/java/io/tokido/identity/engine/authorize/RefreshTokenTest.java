package io.tokido.identity.engine.authorize;

import com.nimbusds.jwt.JWTClaimsSet;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.engine.grant.TokenResult;
import io.tokido.identity.engine.userinfo.UserInfoResult;
import io.tokido.identity.grant.OAuthError;
import io.tokido.identity.grant.TokenResponse;
import io.tokido.identity.user.User;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Date;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class RefreshTokenTest {

    private final Flow flow = new Flow();

    private static TokenResponse success(TokenResult result) {
        assertThat(result).isInstanceOf(TokenResult.Success.class);
        return ((TokenResult.Success) result).response();
    }

    private static void assertError(TokenResult result, OAuthError error) {
        assertThat(result).isInstanceOfSatisfying(TokenResult.Error.class, e -> assertThat(e.error()).isEqualTo(error));
    }

    private TokenResponse login() {
        return success(flow.exchange(flow.login(Flow.request("scope", "openid email offline_access")).get("code")));
    }

    @Test
    void refresh_rotates_the_token_and_keeps_the_login() throws Exception {
        Date loginTime = Date.from(flow.clock.now);
        TokenResponse first = login();
        flow.clock.advance(Duration.ofMinutes(30));
        TokenResponse second = success(flow.refresh(first.refreshToken()));

        assertThat(second.refreshToken()).isNotEqualTo(first.refreshToken());
        assertThat(second.scope()).containsExactlyInAnyOrder("openid", "email", "offline_access");
        JWTClaimsSet id = Flow.claims(second.idToken());
        assertThat(id.getDateClaim("auth_time")).isEqualTo(loginTime);
        assertThat(id.getClaim("nonce")).isNull();
        assertThat(Flow.claims(second.accessToken()).getClaim("grant_id"))
                .isEqualTo(Flow.claims(first.accessToken()).getClaim("grant_id"));
        assertThat(flow.refresh(second.refreshToken())).isInstanceOf(TokenResult.Success.class);
    }

    @Test
    void issued_only_for_offline_access_and_to_clients_with_the_grant() {
        assertThat(success(flow.exchange(flow.login(Flow.request()).get("code"))).refreshToken()).isNull();
        flow.clients.registerHashed(RegisteredClient.builder("spa").redirectUris(Flow.CB)
                .grantTypes("authorization_code").scopes("openid", "offline_access").build());
        String code = Flow.redirectParams(flow.authorize(Flow.request("scope", "openid offline_access"))).get("code");
        assertThat(success(flow.exchange(code)).refreshToken()).isNull();
        assertError(flow.refresh("x"), OAuthError.UNAUTHORIZED_CLIENT);
    }

    @Test
    void reuse_revokes_every_token_of_the_login() {
        TokenResponse first = login();
        TokenResponse second = success(flow.refresh(first.refreshToken()));
        assertError(flow.refresh(first.refreshToken()), OAuthError.INVALID_GRANT);
        assertError(flow.refresh(second.refreshToken()), OAuthError.INVALID_GRANT);
        assertThat(flow.engine.userInfo(second.accessToken())).isInstanceOf(UserInfoResult.Error.class);
    }

    @Test
    void token_of_another_client_is_refused_without_revoking_when_replayed() {
        flow.clients.registerHashed(RegisteredClient.builder("other").grantTypes("refresh_token").build());
        TokenResponse first = login();
        TokenResponse second = success(flow.refresh(first.refreshToken()));
        assertError(flow.refresh(first.refreshToken(), "client_id", "other"), OAuthError.INVALID_GRANT);
        TokenResponse third = success(flow.refresh(second.refreshToken()));
        assertError(flow.refresh(third.refreshToken(), "client_id", "other"), OAuthError.INVALID_GRANT);
    }

    @Test
    void scope_can_shrink_for_one_access_token_but_never_grow() {
        TokenResponse narrow = success(flow.refresh(login().refreshToken(), "scope", "email"));
        assertThat(narrow.scope()).containsExactly("email");
        assertThat(narrow.idToken()).isNull();
        TokenResponse full = success(flow.refresh(narrow.refreshToken()));
        assertThat(full.scope()).contains("openid");
        assertError(flow.refresh(full.refreshToken(), "scope", "admin"), OAuthError.INVALID_SCOPE);
        assertError(flow.refresh(full.refreshToken(), "scope", "read"), OAuthError.INVALID_SCOPE);
    }

    @Test
    void scope_withdrawn_from_the_client_is_not_issued_again() {
        String token = login().refreshToken();
        flow.clients.registerHashed(RegisteredClient.builder("spa").redirectUris(Flow.CB)
                .grantTypes("refresh_token").scopes("openid", "offline_access").build());
        assertThat(success(flow.refresh(token)).scope()).doesNotContain("email");
    }

    @Test
    void lifetime_is_absolute() {
        String token = login().refreshToken();
        for (int day = 0; day < 29; day++) {
            flow.clock.advance(Duration.ofDays(1));
            token = success(flow.refresh(token)).refreshToken();
        }
        flow.clock.advance(Duration.ofDays(1));
        assertError(flow.refresh(token), OAuthError.INVALID_GRANT);
        assertThatIllegalArgumentException().isThrownBy(() -> new Flow(b -> b.refreshTokenTtl(Duration.ZERO)));
    }

    @Test
    void password_reset_ends_earlier_logins_only() {
        TokenResponse first = login();
        flow.clock.advance(Duration.ofMinutes(1));
        String code = Flow.redirectParams(flow.authorize(Flow.request())).get("code");
        TokenResponse before = success(flow.refresh(first.refreshToken()));
        flow.clock.advance(Duration.ofSeconds(5));
        User alice = flow.users.findBySubject("sub-alice").orElseThrow();
        flow.users.save(alice.withPassword(flow.passwords.hash("new"), flow.clock.now));

        assertError(flow.exchange(code), OAuthError.INVALID_GRANT);
        assertError(flow.refresh(before.refreshToken()), OAuthError.INVALID_GRANT);
        assertThat(flow.engine.userInfo(before.accessToken())).isInstanceOf(UserInfoResult.Error.class);
        // The session is gone, too: the login page appears.
        flow.authorize(Flow.request("scope", "openid offline_access"));
        String fresh = Flow.redirectParams(flow.submit("username", "alice", "password", "new")).get("code");
        TokenResponse after = success(flow.exchange(fresh));
        assertThat(flow.refresh(after.refreshToken())).isInstanceOf(TokenResult.Success.class);
        assertThat(flow.engine.userInfo(after.accessToken())).isNotInstanceOf(UserInfoResult.Error.class);
    }

    @Test
    void disabled_user_and_bad_requests_are_refused() {
        String token = login().refreshToken();
        flow.users.save(new User("sub-alice", "alice", null, false, Map.of()));
        assertError(flow.refresh(token), OAuthError.INVALID_GRANT);
        assertError(flow.refresh("made-up"), OAuthError.INVALID_GRANT);
        assertError(flow.refresh(" "), OAuthError.INVALID_REQUEST);
    }
}
