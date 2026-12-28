package io.tokido.identity;

import io.tokido.identity.authn.Authentication;
import io.tokido.identity.authn.AuthorizationRequest;
import io.tokido.identity.claims.ClaimsRequest;
import io.tokido.identity.client.ClientAuthenticationMethod;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.event.IdentityEvent;
import io.tokido.identity.grant.AuthorizationCode;
import io.tokido.identity.grant.IdTokenRequest;
import io.tokido.identity.grant.RefreshToken;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

/** Constructors of 0.9 keep working and leave out what 0.10 added. */
class CompatibilityTest {

    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private static final Authentication ALICE = new Authentication("alice", NOW, null, Set.of());

    @Test
    void requests_codes_and_tokens_without_requested_claims() {
        AuthorizationRequest request = new AuthorizationRequest("c", "https://a/cb", Set.of(), null, null, null,
                Set.of(), null, null, List.of("1"), List.of());
        assertThat(request.claims()).isEqualTo(ClaimsRequest.NONE);
        assertThat(request.acrRequired()).isFalse();
        assertThat(new AuthorizationCode("h", "g", "c", "https://a/cb", Set.of(), null, null, ALICE, NOW, NOW).claims())
                .isEqualTo(ClaimsRequest.NONE);
        assertThat(new RefreshToken("h", "g", "c", Set.of(), ALICE, NOW, NOW).claims()).isEqualTo(ClaimsRequest.NONE);
    }

    @Test
    void clients_without_post_logout_addresses() {
        RegisteredClient client = new RegisteredClient("c", null, null, Set.of(), Set.of(), Set.of(),
                Set.of(ClientAuthenticationMethod.NONE), true, false);
        assertThat(client).isEqualTo(RegisteredClient.builder("c").build());
        assertThat(client.postLogoutRedirectUris()).isEmpty();
        // How a JSON store reads a client that 0.9 saved.
        assertThat(new RegisteredClient("c", null, null, Set.of(), Set.of(), Set.of(),
                Set.of(ClientAuthenticationMethod.NONE), true, false, null)).isEqualTo(client);
        assertThat(new IdTokenRequest("g", client, ALICE, Set.of(), null, null).additionalClaims()).isEmpty();
        assertThat(new IdTokenRequest("g", client, ALICE, Set.of(), null, null, null).additionalClaims()).isEmpty();
    }

    @Test
    void null_means_no_requested_claims() {
        assertThat(new ClaimsRequest(null, null)).isEqualTo(ClaimsRequest.NONE);
        assertThat(new RefreshToken("h", "g", "c", Set.of(), ALICE, NOW, NOW, null).claims())
                .isEqualTo(ClaimsRequest.NONE);
        Set<String> names = new HashSet<>(Set.of("email"));
        ClaimsRequest request = new ClaimsRequest(names, Set.of());
        names.add("name");
        assertThat(request.userInfo()).containsExactly("email");
    }

    @Test
    void post_logout_addresses_follow_the_rules_of_redirect_uris() {
        assertThat(RegisteredClient.builder("c").postLogoutRedirectUris("https://a/bye").build()
                .postLogoutRedirectUris()).containsExactly("https://a/bye");
        for (String bad : List.of("javascript:alert(1)", "/bye", "http://a.example/bye", "https://a/bye#x")) {
            assertThatIllegalArgumentException().isThrownBy(
                    () -> RegisteredClient.builder("c").postLogoutRedirectUris(bad).build());
        }
    }

    @Test
    void a_logout_event_names_the_user_but_not_always_the_client() {
        assertThat(new IdentityEvent.LoggedOut(NOW, null, "alice").subject()).isEqualTo("alice");
        assertThatNullPointerException().isThrownBy(() -> new IdentityEvent.LoggedOut(NOW, "c", null));
    }
}
