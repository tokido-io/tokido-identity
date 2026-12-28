package io.tokido.identity.test;

import io.tokido.identity.key.EncryptionKeyStore;
import org.apiguardian.api.API;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Contract any {@link EncryptionKeyStore} must satisfy. */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public abstract class EncryptionKeyStoreContract {

    protected abstract EncryptionKeyStore createEncryptionKeyStore();

    @Test
    protected void current_key_is_stable_and_accepted_for_decryption() {
        EncryptionKeyStore store = createEncryptionKeyStore();
        assertThat(store.currentEncryptionKey()).isEqualTo(store.currentEncryptionKey());
        assertThat(store.decryptionKeys()).contains(store.currentEncryptionKey());
    }

    @Test
    protected void key_ids_are_unique() {
        assertThat(createEncryptionKeyStore().decryptionKeys()).extracting("kid").doesNotHaveDuplicates();
    }
}
