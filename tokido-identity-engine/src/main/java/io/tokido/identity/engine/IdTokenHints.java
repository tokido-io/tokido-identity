package io.tokido.identity.engine;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import io.tokido.identity.key.KeyStore;
import io.tokido.identity.key.VerificationKey;

import java.net.URI;
import java.security.interfaces.RSAPublicKey;
import java.util.Objects;
import java.util.Optional;

/** Reads the subject of an {@code id_token_hint}. An expired hint is fine; a foreign or forged one is not. */
public final class IdTokenHints {

    private final URI issuer;
    private final KeyStore keys;

    public IdTokenHints(URI issuer, KeyStore keys) {
        this.issuer = Objects.requireNonNull(issuer, "issuer");
        this.keys = Objects.requireNonNull(keys, "keys");
    }

    public Optional<String> subject(String idToken) {
        try {
            SignedJWT jwt = SignedJWT.parse(idToken);
            if (!JWSAlgorithm.RS256.equals(jwt.getHeader().getAlgorithm())
                    || !issuer.toString().equals(jwt.getJWTClaimsSet().getIssuer())) {
                return Optional.empty();
            }
            for (VerificationKey key : keys.verificationKeys()) {
                if (key.kid().equals(jwt.getHeader().getKeyID())
                        && jwt.verify(new RSASSAVerifier((RSAPublicKey) key.publicKey()))) {
                    return Optional.ofNullable(jwt.getJWTClaimsSet().getSubject());
                }
            }
            return Optional.empty();
        } catch (Exception e) {
            return Optional.empty();
        }
    }
}
