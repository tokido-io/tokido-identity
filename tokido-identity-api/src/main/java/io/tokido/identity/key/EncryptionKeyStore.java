package io.tokido.identity.key;

import org.apiguardian.api.API;

import java.util.List;

/**
 * Source of the keys that encrypt login and session cookies. Keys must be shared by all instances of the
 * provider, otherwise a login started on one instance cannot finish on another. Implementations must be
 * safe for concurrent reads.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public interface EncryptionKeyStore {

    /**
     * The key used to encrypt new cookies.
     *
     * @return the current key; never null
     */
    EncryptionKey currentEncryptionKey();

    /**
     * All keys accepted for decryption: the current key plus rotated-out keys whose cookies may still be live.
     *
     * @return non-null, immutable, never-empty list
     */
    List<EncryptionKey> decryptionKeys();
}
