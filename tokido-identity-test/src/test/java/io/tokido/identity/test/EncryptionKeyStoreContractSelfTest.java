package io.tokido.identity.test;

import io.tokido.identity.key.EncryptionKey;
import io.tokido.identity.key.EncryptionKeyStore;

import javax.crypto.spec.SecretKeySpec;
import java.util.List;

class EncryptionKeyStoreContractSelfTest extends EncryptionKeyStoreContract {

    @Override
    protected EncryptionKeyStore createEncryptionKeyStore() {
        EncryptionKey key = new EncryptionKey("k1", new SecretKeySpec(new byte[32], "AES"),
                Fixtures.fixedClock().instant());
        return new EncryptionKeyStore() {
            @Override public EncryptionKey currentEncryptionKey() {
                return key;
            }

            @Override public List<EncryptionKey> decryptionKeys() {
                return List.of(key);
            }
        };
    }
}
