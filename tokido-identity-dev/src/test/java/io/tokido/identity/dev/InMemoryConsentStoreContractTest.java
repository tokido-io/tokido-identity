package io.tokido.identity.dev;

import io.tokido.identity.consent.ConsentStore;
import io.tokido.identity.test.ConsentStoreContract;

class InMemoryConsentStoreContractTest extends ConsentStoreContract {
    @Override
    protected ConsentStore createConsentStore() {
        return new InMemoryConsentStore();
    }
}
