package io.tokido.identity.dev;

import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.test.GrantStoreContract;

class InMemoryGrantStoreContractTest extends GrantStoreContract {
    @Override
    protected GrantStore createGrantStore() {
        return new InMemoryGrantStore();
    }
}
