package io.tokido.identity.engine;

import com.nimbusds.jwt.JWTClaimsSet;
import io.tokido.identity.engine.signing.OwnTokens;
import io.tokido.identity.key.KeyStore;
import org.apiguardian.api.API;

import java.net.URI;
import java.time.Clock;
import java.util.Optional;

/** Reads the subject of an {@code id_token_hint}. An expired hint is fine; a foreign or forged one is not. */
@API(status = API.Status.INTERNAL, since = "0.9.0")
public final class IdTokenHints {

    private final OwnTokens tokens;

    public IdTokenHints(URI issuer, KeyStore keys, Clock clock) {
        this.tokens = new OwnTokens(issuer, keys, clock);
    }

    /** The claims of an ID token this provider issued, expired or not. An access token does not count. */
    public Optional<JWTClaimsSet> idToken(String idToken) {
        return tokens.verifySignature(idToken).filter(claims -> claims.getClaim("scope") == null);
    }

    public Optional<String> subject(String idToken) {
        return tokens.verifySignature(idToken).map(JWTClaimsSet::getSubject);
    }
}
