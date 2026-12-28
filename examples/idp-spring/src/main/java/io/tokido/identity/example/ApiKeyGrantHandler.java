package io.tokido.identity.example;

import io.tokido.identity.grant.AccessTokenRequest;
import io.tokido.identity.grant.GrantContext;
import io.tokido.identity.grant.GrantHandler;
import io.tokido.identity.grant.MintedToken;
import io.tokido.identity.grant.OAuthError;
import io.tokido.identity.grant.OAuthException;
import io.tokido.identity.grant.TokenResponse;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.Map;
import java.util.Set;

/**
 * A custom grant: a client exchanges a customer's API key for a short-lived token of that customer. Being a bean is
 * all it takes. DEV ONLY: the key is a well-known literal.
 */
@Component
public class ApiKeyGrantHandler implements GrantHandler {

    /** Extension grants are named by a URI (RFC 6749 §4.5). */
    static final String GRANT_TYPE = "urn:example:api-key";
    private static final Map<String, String> CUSTOMER_BY_KEY = Map.of("demo-api-key", "customer-42");

    @Override
    public String grantType() {
        return GRANT_TYPE;
    }

    @Override
    public TokenResponse handle(GrantContext context) {
        if (!context.client().allowedGrantTypes().contains(GRANT_TYPE)) {
            throw new OAuthException(OAuthError.UNAUTHORIZED_CLIENT, "client may not exchange API keys");
        }
        String key = context.request().parameters().get("api_key");
        if (key == null) {
            throw new OAuthException(OAuthError.INVALID_REQUEST, "missing api_key");
        }
        String customer = CUSTOMER_BY_KEY.get(key);
        if (customer == null) {
            throw new OAuthException(OAuthError.INVALID_GRANT, "unknown api_key");
        }
        Set<String> scopes = Set.of("read");
        MintedToken token = context.minter().mintAccessToken(new AccessTokenRequest(GRANT_TYPE, context.client(),
                customer, scopes, Set.of(), Map.of()));
        return new TokenResponse(token.value(), "Bearer", Duration.between(token.issuedAt(), token.expiresAt()), scopes);
    }
}
