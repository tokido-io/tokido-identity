package io.tokido.identity.jdbc;

import io.tokido.identity.key.KeyStore;
import io.tokido.identity.key.SignatureAlgorithm;
import io.tokido.identity.key.SigningKey;
import io.tokido.identity.key.VerificationKey;
import org.apiguardian.api.API;

import javax.crypto.SecretKey;
import javax.sql.DataSource;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Clock;
import java.util.List;

/**
 * {@link KeyStore} that creates and rotates RS256 keys by itself and shares them between instances. Private keys are
 * stored encrypted with a master key, which must be kept outside the database.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.8.0")
public final class JdbcKeyStore implements KeyStore {

    private final KeyTable<SigningKey> keys;

    public JdbcKeyStore(DataSource dataSource, SecretKey masterKey, Clock clock) {
        this(dataSource, masterKey, clock, KeyRotation.DEFAULT);
    }

    /** @param masterKey 256-bit AES key */
    public JdbcKeyStore(DataSource dataSource, SecretKey masterKey, Clock clock, KeyRotation rotation) {
        this.keys = new KeyTable<>(dataSource, "sig", masterKey, clock, rotation, JdbcKeyStore::generate,
                JdbcKeyStore::toKey);
    }

    @Override
    public SigningKey currentSigningKey() {
        return keys.current();
    }

    @Override
    public List<VerificationKey> verificationKeys() {
        return keys.accepted().stream().map(SigningKey::toVerificationKey).toList();
    }

    private static byte[] generate() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair().getPrivate().getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("RSA key generation failed", e);
        }
    }

    private static SigningKey toKey(KeyTable.Material material) {
        try {
            KeyFactory rsa = KeyFactory.getInstance("RSA");
            RSAPrivateCrtKey key = (RSAPrivateCrtKey) rsa.generatePrivate(new PKCS8EncodedKeySpec(material.bytes()));
            return new SigningKey(material.kid(), SignatureAlgorithm.RS256, key,
                    rsa.generatePublic(new RSAPublicKeySpec(key.getModulus(), key.getPublicExponent())),
                    material.createdAt(), null);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("key " + material.kid() + " is not an RSA key", e);
        }
    }
}
