package io.tokido.identity.engine;

import io.tokido.identity.config.DiscoveryConfig;
import io.tokido.identity.key.KeyStore;
import io.tokido.identity.key.VerificationKey;
import io.tokido.identity.protocol.DiscoveryDocument;

import java.net.URI;
import java.util.List;
import java.util.Map;

/** Builds the {@link DiscoveryDocument} from issuer config and the key store. */
public final class Discovery {

    private static final List<String> CLAIMS_BASELINE =
            List.of("sub", "iss", "aud", "exp", "iat");
    private static final List<String> SCOPES_BASELINE =
            List.of("openid", "profile", "email");

    private Discovery() {
    }

    /** Metadata of an engine without an authorization endpoint. */
    public static DiscoveryDocument build(DiscoveryConfig config, KeyStore store,
                                          List<String> grantTypesSupported,
                                          List<String> tokenEndpointAuthMethodsSupported) {
        return build(config, store, grantTypesSupported, tokenEndpointAuthMethodsSupported, false);
    }

    /**
     * @param grantTypesSupported             grant types actually wired (feature-derived); empty → omitted
     * @param tokenEndpointAuthMethodsSupported token-endpoint auth methods actually wired; empty → omitted
     * @param pkce whether the authorization endpoint is wired (it always supports PKCE and returns {@code iss})
     */
    public static DiscoveryDocument build(DiscoveryConfig config, KeyStore store,
                                          List<String> grantTypesSupported,
                                          List<String> tokenEndpointAuthMethodsSupported,
                                          boolean pkce) {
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
                SCOPES_BASELINE,
                CLAIMS_BASELINE,
                // Feature-derived: advertise exactly the grants and auth methods that are
                // wired. RFC 8414 §2 gives omitted grant_types_supported the default
                // ["authorization_code","implicit"], so we emit explicit values (or omit
                // the key entirely when nothing is wired) rather than over-advertising.
                grantTypesSupported,
                pkce ? List.of("S256") : List.of(),
                tokenEndpointAuthMethodsSupported,
                pkce ? Map.of("authorization_response_iss_parameter_supported", true) : Map.of());
    }

    static URI endpoint(URI issuer, String path) {
        String base = issuer.toString();
        String sep = base.endsWith("/") ? "" : "/";
        return URI.create(base + sep + path);
    }
}
