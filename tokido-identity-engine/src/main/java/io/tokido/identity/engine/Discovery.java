package io.tokido.identity.engine;

import io.tokido.identity.config.DiscoveryConfig;
import io.tokido.identity.engine.userinfo.ScopeClaims;
import io.tokido.identity.key.KeyStore;
import io.tokido.identity.key.VerificationKey;
import io.tokido.identity.protocol.DiscoveryDocument;
import org.apiguardian.api.API;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/** Builds the {@link DiscoveryDocument} from issuer config and the key store. */
@API(status = API.Status.INTERNAL, since = "0.1.0")
public final class Discovery {

    private static final List<String> CLAIMS_BASELINE =
            List.of("sub", "iss", "aud", "exp", "iat");
    private static final List<String> SCOPES_BASELINE =
            List.of("openid", "profile", "email");

    private static final List<String> TOKEN_CLAIMS =
            List.of("sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "at_hash");

    private Discovery() {
    }

    /** Metadata of an engine without an authorization endpoint. */
    public static DiscoveryDocument build(DiscoveryConfig config, KeyStore store,
                                          List<String> grantTypesSupported,
                                          List<String> tokenEndpointAuthMethodsSupported) {
        return build(config, store, grantTypesSupported, tokenEndpointAuthMethodsSupported, null, Map.of());
    }

    /**
     * @param grantTypesSupported             grant types actually wired (feature-derived); empty → omitted
     * @param tokenEndpointAuthMethodsSupported token-endpoint auth methods actually wired; empty → omitted
     * @param userClaims user claims per scope if the authorization endpoint is wired, else null. That endpoint
     *                   always supports PKCE
     * @param additionalMetadata further members, for endpoints this document has no field for
     */
    public static DiscoveryDocument build(DiscoveryConfig config, KeyStore store,
                                          List<String> grantTypesSupported,
                                          List<String> tokenEndpointAuthMethodsSupported,
                                          ScopeClaims userClaims,
                                          Map<String, Object> additionalMetadata) {
        boolean interactive = userClaims != null;
        URI issuer = config.issuer();
        List<String> algs = store.verificationKeys().stream()
                .map(VerificationKey::alg).map(Enum::name).distinct().toList();
        return new DiscoveryDocument(
                issuer,
                endpoint(issuer, "authorize"),
                endpoint(issuer, "token"),
                endpoint(issuer, "userinfo"),
                endpoint(issuer, "jwks"),
                List.of("code"),
                List.of("query"),
                List.of("public"),
                algs,
                interactive ? concat(List.of("openid", "offline_access"), userClaims.scopes()) : SCOPES_BASELINE,
                interactive ? concat(TOKEN_CLAIMS, userClaims.claims()) : CLAIMS_BASELINE,
                // Feature-derived: advertise exactly the grants and auth methods that are
                // wired. RFC 8414 §2 gives omitted grant_types_supported the default
                // ["authorization_code","implicit"], so we emit explicit values (or omit
                // the key entirely when nothing is wired) rather than over-advertising.
                grantTypesSupported,
                interactive ? List.of("S256") : List.of(),
                tokenEndpointAuthMethodsSupported,
                additionalMetadata);
    }

    private static List<String> concat(List<String> a, List<String> b) {
        return Stream.concat(a.stream(), b.stream()).distinct().toList();
    }

    public static URI endpoint(URI issuer, String path) {
        String base = issuer.toString();
        String sep = base.endsWith("/") ? "" : "/";
        return URI.create(base + sep + path);
    }
}
