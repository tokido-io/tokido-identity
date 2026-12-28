package io.tokido.identity.test;

import io.tokido.identity.consent.Consent;
import io.tokido.identity.consent.ConsentStore;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

class ConsentStoreContractSelfTest extends ConsentStoreContract {
    @Override
    protected ConsentStore createConsentStore() {
        Map<String, Consent> map = new HashMap<>();
        return new ConsentStore() {
            @Override public Optional<Consent> find(String subject, String clientId) {
                return Optional.ofNullable(map.get(subject + "/" + clientId));
            }

            @Override public void save(Consent consent) {
                map.put(consent.subject() + "/" + consent.clientId(), consent);
            }
        };
    }
}
