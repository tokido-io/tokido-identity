package io.tokido.identity;

import io.tokido.identity.authn.Authentication;
import io.tokido.identity.authn.AuthnResult;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.grant.GrantContext;
import io.tokido.identity.grant.IdTokenRequest;
import io.tokido.identity.grant.MintedToken;
import io.tokido.identity.grant.TokenRequest;
import io.tokido.identity.grant.TokenResponse;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** Plugins log what they are given; that must not put credentials into logs. */
class ToStringTest {

    @Test
    void credentials_are_not_printed() {
        RegisteredClient client = RegisteredClient.builder("web").secretHash("S3CRET").requirePkce(false).build();
        TokenRequest request = new TokenRequest("authorization_code", Set.of("read"),
                Map.of("client_secret", "S3CRET", "code", "S3CRET"));
        Authentication login = new Authentication("alice", Instant.EPOCH, null, Set.of());
        assertThat(new GrantContext(request, client, r -> null).toString()).contains("web", "client_secret", "read")
                .doesNotContain("S3CRET");
        assertThat(new TokenResponse("S3CRET", "Bearer", Duration.ofMinutes(1), Set.of("read"), "S3CRET", "S3CRET")
                .toString()).contains("read").doesNotContain("S3CRET");
        assertThat(new MintedToken("S3CRET", Instant.EPOCH, Instant.MAX).toString()).doesNotContain("S3CRET");
        assertThat(new IdTokenRequest("x", client, login, Set.of(), null, "S3CRET").toString()).contains("web")
                .doesNotContain("S3CRET");
        assertThat(new AuthnResult.Redirect(URI.create("https://up.example/a?nonce=S3CRET"), Map.of("verifier", "S3CRET"))
                .toString()).contains("up.example", "verifier").doesNotContain("S3CRET");
        assertThat(new AuthnResult.Prompt("otp", Map.of(), "wrong", Map.of("k", "S3CRET")).toString())
                .contains("otp", "wrong").doesNotContain("S3CRET");
    }
}
