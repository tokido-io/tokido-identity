package io.tokido.identity.test;

import io.tokido.identity.consent.Consent;
import io.tokido.identity.consent.ConsentStore;
import org.apiguardian.api.API;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** Contract any {@link ConsentStore} must satisfy. */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public abstract class ConsentStoreContract {

    private static final Instant NOW = Instant.parse("2026-06-26T00:00:00Z");

    protected abstract ConsentStore createConsentStore();

    @Test
    protected void consent_is_kept_per_user_and_client() {
        ConsentStore store = createConsentStore();
        Consent consent = new Consent("user-1", "c1", Set.of("openid", "email"), NOW);
        store.save(consent);
        assertThat(store.find("user-1", "c1")).contains(consent);
        assertThat(store.find("user-1", "c2")).isEmpty();
        assertThat(store.find("user-2", "c1")).isEmpty();
    }

    @Test
    protected void saving_again_replaces_the_scopes() {
        ConsentStore store = createConsentStore();
        store.save(new Consent("user-1", "c1", Set.of("openid", "email"), NOW));
        Consent later = new Consent("user-1", "c1", Set.of("openid", "read"), NOW.plusSeconds(1));
        store.save(later);
        assertThat(store.find("user-1", "c1")).contains(later);
    }
}
