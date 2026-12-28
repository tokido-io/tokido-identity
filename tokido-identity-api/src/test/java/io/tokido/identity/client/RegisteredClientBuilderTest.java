package io.tokido.identity.client;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class RegisteredClientBuilderTest {

    @Test
    void confidential_client_defaults() {
        RegisteredClient c = RegisteredClient.builder("web").secretHash("h").clientName("Web")
                .redirectUris("https://app.example.com/cb").grantTypes("authorization_code").scopes("openid").build();
        assertThat(c.isPublic()).isFalse();
        assertThat(c.requirePkce()).isTrue();
        assertThat(c.clientName()).isEqualTo("Web");
        assertThat(c.tokenEndpointAuthMethods()).containsExactlyInAnyOrder(
                ClientAuthenticationMethod.CLIENT_SECRET_BASIC, ClientAuthenticationMethod.CLIENT_SECRET_POST);
    }

    @Test
    void client_without_secret_is_public_and_named_after_its_id() {
        RegisteredClient c = RegisteredClient.builder("spa").build();
        assertThat(c.isPublic()).isTrue();
        assertThat(c.clientName()).isEqualTo("spa");
        assertThat(c.tokenEndpointAuthMethods()).containsExactly(ClientAuthenticationMethod.NONE);
    }

    @Test
    void auth_methods_must_fit_the_client_type() {
        assertThatIllegalArgumentException().isThrownBy(() -> RegisteredClient.builder("spa")
                .authMethods(ClientAuthenticationMethod.CLIENT_SECRET_BASIC).build());
        assertThatIllegalArgumentException().isThrownBy(() -> RegisteredClient.builder("web").secretHash("h")
                .authMethods(ClientAuthenticationMethod.NONE).build());
    }

    @Test
    void public_client_cannot_opt_out_of_pkce_or_use_client_credentials() {
        assertThatIllegalArgumentException().isThrownBy(() -> RegisteredClient.builder("spa").requirePkce(false).build());
        assertThatIllegalArgumentException().isThrownBy(
                () -> RegisteredClient.builder("spa").grantTypes("client_credentials").build());
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://app.example.com/cb?tenant=1", "http://localhost:9000/cb", "http://127.0.0.1/cb",
            "http://[::1]:80/cb", "com.example.app:/cb"})
    void accepts_safe_redirect_uris(String uri) {
        assertThat(RegisteredClient.builder("c").redirectUris(uri).build().redirectUris()).containsExactly(uri);
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://app.example.com/cb", "https://app.example.com/cb#f", "/cb", "javascript:alert(1)",
            "JavaScript:alert(1)", "data:text/html,x", "https:///cb", "https://exa mple.com"})
    void rejects_unsafe_redirect_uris(String uri) {
        assertThatIllegalArgumentException().isThrownBy(() -> RegisteredClient.builder("c").redirectUris(uri).build());
    }
}
