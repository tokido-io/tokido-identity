package io.tokido.identity.event;

import io.tokido.identity.grant.OAuthError;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

class IdentityEventTest {

    private static final Instant NOW = Instant.parse("2026-06-26T00:00:00Z");

    @Test
    void sets_are_copied() {
        Set<String> values = new LinkedHashSet<>(Set.of("a"));
        var login = new IdentityEvent.LoginSucceeded(NOW, "c", "s", values);
        var consent = new IdentityEvent.ConsentAnswered(NOW, "c", "s", values, true);
        var issued = new IdentityEvent.TokenIssued(NOW, "c", "g", values);
        values.add("b");
        assertThat(login.amr()).containsExactly("a");
        assertThat(consent.scopes()).containsExactly("a");
        assertThat(issued.scopes()).containsExactly("a");
    }

    @Test
    void only_documented_components_may_be_null() {
        assertThat(new IdentityEvent.TokenRefused(NOW, null, OAuthError.INVALID_CLIENT).clientId()).isNull();
        assertThat(new IdentityEvent.LoginFailed(NOW, "c", "password", null, null).subject()).isNull();
        assertThatNullPointerException().isThrownBy(
                () -> new IdentityEvent.LoginFailed(NOW, null, "password", null, null));
        assertThatNullPointerException().isThrownBy(
                () -> new IdentityEvent.ReuseDetected(NOW, "c", "s", null, "refresh_token"));
        assertThat(new IdentityEvent.ReuseDetected(NOW, "c", "s", "g", "refresh_token").at()).isEqualTo(NOW);
    }
}
