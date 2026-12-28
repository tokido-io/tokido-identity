package io.tokido.identity.engine.signing;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.tokido.identity.key.KeyStore;
import io.tokido.identity.key.VerificationKey;
import org.apiguardian.api.API;

import java.net.URI;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/** Verifies JWTs this provider issued. */
@API(status = API.Status.INTERNAL, since = "0.9.0")
public final class OwnTokens {

    private final URI issuer;
    private final KeyStore keys;
    private final Clock clock;

    public OwnTokens(URI issuer, KeyStore keys, Clock clock) {
        this.issuer = Objects.requireNonNull(issuer, "issuer");
        this.keys = Objects.requireNonNull(keys, "keys");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** Claims of a JWT signed by us with our issuer, expired or not; empty for anything else. */
    public Optional<JWTClaimsSet> verifySignature(String token) {
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            if (!JWSAlgorithm.RS256.equals(jwt.getHeader().getAlgorithm())
                    || !issuer.toString().equals(claims.getIssuer())) {
                return Optional.empty();
            }
            for (VerificationKey key : keys.verificationKeys()) {
                if (key.kid().equals(jwt.getHeader().getKeyID()) && key.validAt(clock.instant())
                        && jwt.verify(new RSASSAVerifier((RSAPublicKey) key.publicKey()))) {
                    return Optional.of(claims);
                }
            }
            return Optional.empty();
        } catch (Exception e) {
            return Optional.empty(); // not a JWT, or not one we could have issued
        }
    }

    /**
     * Claims of an unexpired access token we issued. ID tokens are told apart by {@code scope}, a reserved claim
     * that only access tokens carry; {@code typ} is not relied on because a custom signer may omit it.
     */
    public Optional<JWTClaimsSet> verifyAccessToken(String token, Instant now) {
        return verifySignature(token).filter(claims -> claims.getClaim("scope") instanceof String
                && claims.getExpirationTime() != null && claims.getExpirationTime().toInstant().isAfter(now));
    }
}
