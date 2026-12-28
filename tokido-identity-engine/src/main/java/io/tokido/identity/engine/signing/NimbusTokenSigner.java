package io.tokido.identity.engine.signing;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.tokido.identity.key.SigningKey;
import io.tokido.identity.signing.SigningException;
import io.tokido.identity.signing.TokenSigner;
import org.apiguardian.api.API;

import java.security.interfaces.RSAPrivateKey;

/**
 * Default {@link TokenSigner} backed by Nimbus JOSE+JWT. v0.1 supports RS256.
 * Ported from the auth-server harvest (signing primitive only): no claim
 * assembly, no key loading, no wall-clock — the engine supplies the key and the
 * claims JSON.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.1.0")
public final class NimbusTokenSigner implements TokenSigner {

    @Override
    public String sign(String claimsJson, SigningKey key, String type) {
        if (key.privateKey() == null) {
            throw new SigningException("key " + key.kid() + " has no private key; it needs its own TokenSigner");
        }
        try {
            JWTClaimsSet claims = JWTClaimsSet.parse(claimsJson);
            JWSHeader.Builder header = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.kid());
            if (type != null) {
                header.type(new JOSEObjectType(type));
            }
            SignedJWT jwt = new SignedJWT(header.build(), claims);
            jwt.sign(new RSASSASigner((RSAPrivateKey) key.privateKey()));
            return jwt.serialize();
        } catch (Exception e) {
            throw new SigningException("failed to sign claims with kid " + key.kid(), e);
        }
    }
}
