package io.tokido.identity.authn;

import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.grant.AccessTokenRequest;
import io.tokido.identity.grant.AuthorizationCode;
import io.tokido.identity.grant.IdTokenRequest;
import io.tokido.identity.grant.Redemption;
import io.tokido.identity.grant.TokenMinter;
import io.tokido.identity.key.SigningKey;
import io.tokido.identity.signing.TokenSigner;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AuthnTypesTest {

    private static final Instant NOW = Instant.parse("2026-06-26T00:00:00Z");
    private static final RegisteredClient CLIENT = RegisteredClient.builder("c1").build();
    private static final AuthorizationRequest REQUEST = new AuthorizationRequest("c1", "https://a/cb",
            Set.of("openid"), null, null, null, null, null, null, null, null);

    @Test
    void request_normalizes_absent_collections_and_knows_openid() {
        assertThat(REQUEST.isOpenId()).isTrue();
        assertThat(REQUEST.prompts()).isEmpty();
        assertThat(REQUEST.acrValues()).isEmpty();
        assertThat(REQUEST.uiLocales()).isEmpty();
        assertThat(new AuthorizationRequest("c1", "https://a/cb", null, null, null, null, Set.of("login"), null,
                null, List.of("1"), List.of("de")).isOpenId()).isFalse();
    }

    @Test
    void context_does_not_print_submitted_values() {
        AuthnContext ctx = new AuthnContext(REQUEST, CLIENT, Map.of("password", "hunter2"), null, null,
                URI.create("https://idp/login/callback"), NOW);
        assertThat(ctx.toString()).contains("password").doesNotContain("hunter2");
        assertThat(ctx.state()).isEmpty();
        assertThat(new AuthnContext(REQUEST, CLIENT, null, Map.of(), null, ctx.callbackUri(), NOW).input()).isEmpty();
    }

    @Test
    void authentication_requires_a_subject() {
        assertThatIllegalArgumentException().isThrownBy(() -> new Authentication(" ", NOW, null, Set.of()));
        assertThat(new Authentication("s", NOW, null, null).amr()).isEmpty();
    }

    @Test
    void results_default_their_collections() {
        assertThat(new AuthnResult.Prompt("login", "bad").model()).isEmpty();
        assertThat(new AuthnResult.Prompt("login", null, null, null).state()).isEmpty();
        assertThat(new AuthnResult.Redirect(URI.create("https://up"), null).state()).isEmpty();
        assertThat(new AuthnResult.Deny("no").reason()).isEqualTo("no");
        assertThat(new AuthnResult.Skip()).isEqualTo(new AuthnResult.Skip());
        assertThatNullPointerException().isThrownBy(() -> new AuthnResult.Success(null));
    }

    @Test
    void steps_offer_no_login_option_by_default() {
        AuthnStep step = new AuthnStep() {
            @Override public String id() {
                return "x";
            }

            @Override public AuthnResult authenticate(AuthnContext context) {
                return new AuthnResult.Skip();
            }
        };
        assertThat(step.loginOption()).isEqualTo(Optional.empty());
        assertThat(new LoginOption("up", "Upstream").label()).isEqualTo("Upstream");
    }

    @Test
    void view_defaults_its_collections() {
        InteractionView view = new InteractionView("error", null, null, null, null, null, "e", null);
        assertThat(view.model()).isEmpty();
        assertThat(view.loginOptions()).isEmpty();
    }

    @Test
    void grant_value_types_copy_their_scopes() {
        Authentication auth = new Authentication("s", NOW, null, Set.of());
        AuthorizationCode code = new AuthorizationCode("h", "g", "c1", "u", Set.of("a"), null, null, auth, NOW, NOW);
        assertThatThrownBy(() -> code.scopes().add("b")).isInstanceOf(UnsupportedOperationException.class);
        assertThat(new IdTokenRequest("g", CLIENT, auth, null, null, null).scopes()).isEmpty();
        assertThat(new AccessTokenRequest("g", CLIENT, "s", Set.of(), Set.of(), Map.of(), "grant").grantId())
                .isEqualTo("grant");
        assertThat(new Redemption.Redeemed<>("a")).isNotEqualTo(new Redemption.Replayed<>("a"));
        assertThat(new Redemption.Unknown<String>()).isEqualTo(new Redemption.Unknown<String>());
    }

    @Test
    void spi_defaults_keep_v0_2_implementations_working() {
        TokenMinter minter = request -> null;
        assertThatThrownBy(() -> minter.mintIdToken(null)).isInstanceOf(UnsupportedOperationException.class);
        TokenSigner signer = (String json, SigningKey key, String type) -> type + ":" + json;
        assertThat(signer.sign("{}", null)).isEqualTo("null:{}");
    }
}
