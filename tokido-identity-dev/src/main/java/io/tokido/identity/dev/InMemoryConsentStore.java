package io.tokido.identity.dev;

import io.tokido.identity.consent.Consent;
import io.tokido.identity.consent.ConsentStore;
import org.apiguardian.api.API;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** DEV-ONLY in-memory {@link ConsentStore}. */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public final class InMemoryConsentStore implements ConsentStore {

    private final Map<List<String>, Consent> consents = new ConcurrentHashMap<>();

    @Override
    public Optional<Consent> find(String subject, String clientId) {
        return Optional.ofNullable(consents.get(List.of(subject, clientId)));
    }

    @Override
    public void save(Consent consent) {
        consents.put(List.of(consent.subject(), consent.clientId()), consent);
    }
}
