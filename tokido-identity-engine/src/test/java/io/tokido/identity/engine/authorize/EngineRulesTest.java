package io.tokido.identity.engine.authorize;

import io.tokido.identity.engine.IdentityEngine;
import io.tokido.identity.engine.grant.TokenResult;
import io.tokido.identity.engine.signing.NimbusTokenSigner;
import io.tokido.identity.engine.userinfo.UserInfoResult;
import io.tokido.identity.grant.GrantContext;
import io.tokido.identity.grant.GrantHandler;
import io.tokido.identity.grant.OAuthError;
import io.tokido.identity.grant.TokenResponse;
import io.tokido.identity.key.SigningKey;
import io.tokido.identity.signing.SigningException;
import io.tokido.identity.test.Fixtures;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/** Rules the engine enforces for stores and plugins, so that these need not. */
class EngineRulesTest {

    private static final Instant START = new Flow.MovableClock().now;

    @Test
    void an_expired_key_neither_signs_nor_counts() {
        SigningKey key = Fixtures.rsaSigningKey("old");
        SigningKey expiring = new SigningKey("old", key.alg(), key.privateKey(), key.publicKey(),
                START.minus(Duration.ofDays(1)), START.plus(Duration.ofMinutes(5)));
        Flow flow = new Flow(b -> b.keyStore(Fixtures.singleKeyStore(expiring)));
        TokenResponse tokens = ((TokenResult.Success) flow.exchange(
                flow.login(Flow.request("scope", "openid offline_access")).get("code"))).response();
        assertThat(flow.engine.jwks().keys()).hasSize(1);
        assertThat(flow.engine.userInfo(tokens.accessToken())).isInstanceOf(UserInfoResult.Success.class);

        flow.clock.advance(Duration.ofMinutes(5));
        assertThat(flow.engine.jwks().keys()).isEmpty();
        assertThat(flow.engine.userInfo(tokens.accessToken())).isInstanceOf(UserInfoResult.Error.class);
        assertThat(((TokenResult.Error) flow.refresh(tokens.refreshToken())).error())
                .isEqualTo(OAuthError.SERVER_ERROR);
    }

    @Test
    void the_default_signer_needs_the_private_key() {
        SigningKey key = Fixtures.rsaSigningKey("hsm");
        SigningKey remote = new SigningKey("hsm", key.alg(), null, key.publicKey(), key.createdAt(), null);
        assertThatExceptionOfType(SigningException.class)
                .isThrownBy(() -> new NimbusTokenSigner().sign("{}", remote)).withMessageContaining("no private key");
    }

    @Test
    void a_custom_grant_runs_only_for_clients_registered_for_it() {
        GrantHandler careless = new GrantHandler() {
            @Override public String grantType() {
                return "urn:x";
            }

            @Override public TokenResponse handle(GrantContext context) {
                return new TokenResponse("t", "Bearer", Duration.ofMinutes(1), Set.of());
            }
        };
        IdentityEngine engine = new Flow(b -> b.register(careless)).engine;
        assertThat(((TokenResult.Error) engine.token(null, Map.of("client_id", "spa", "grant_type", "urn:x"))).error())
                .isEqualTo(OAuthError.UNAUTHORIZED_CLIENT);
    }
}
