package io.tokido.identity.dev;

import io.tokido.identity.key.EncryptionKey;
import io.tokido.identity.key.EncryptionKeyStore;
import io.tokido.identity.test.EncryptionKeyStoreContract;
import io.tokido.identity.test.Fixtures;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class InMemoryEncryptionKeyStoreTest extends EncryptionKeyStoreContract {
    @Override
    protected EncryptionKeyStore createEncryptionKeyStore() {
        return new InMemoryEncryptionKeyStore(Fixtures.fixedClock());
    }

    @Test
    void rotation_keeps_the_old_key_for_decryption() {
        var store = new InMemoryEncryptionKeyStore(Fixtures.fixedClock());
        EncryptionKey old = store.currentEncryptionKey();
        store.rotate();
        assertThat(store.currentEncryptionKey()).isNotEqualTo(old);
        assertThat(store.decryptionKeys()).containsExactly(store.currentEncryptionKey(), old);
    }
}
