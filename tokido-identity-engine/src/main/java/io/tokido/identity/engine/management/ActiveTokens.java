package io.tokido.identity.engine.management;

import com.nimbusds.jwt.JWTClaimsSet;
import io.tokido.identity.client.ClientStore;
import io.tokido.identity.engine.signing.OwnTokens;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.user.UserStore;
import org.apiguardian.api.API;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/** Decides whether an access token is still good. */
@API(status = API.Status.INTERNAL, since = "0.9.0")
public final class ActiveTokens {

    /**
     * Access-token claim with the milliseconds of the login. {@code iat} has only seconds and can be later than a
     * password reset that overtook the request.
     */
    public static final String LOGIN_AT = "login_at_ms";

    private final OwnTokens tokens;
    private final ClientStore clients;
    private final GrantStore grants;
    private final UserStore users;
    private final Clock clock;

    /**
     * @param grants null if tokens cannot be revoked
     * @param users  null if there are no user tokens
     */
    public ActiveTokens(OwnTokens tokens, ClientStore clients, GrantStore grants, UserStore users, Clock clock) {
        this.tokens = Objects.requireNonNull(tokens, "tokens");
        this.clients = Objects.requireNonNull(clients, "clients");
        this.grants = grants;
        this.users = users;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Claims of an access token that we issued and that has not expired or been revoked, whose client still exists and
     * whose user, if it belongs to a login, is enabled and has not ended the logins of that time.
     */
    public Optional<JWTClaimsSet> find(String token) {
        return tokens.verifyAccessToken(token, clock.instant()).filter(claims -> {
            if (!(claims.getClaim("client_id") instanceof String clientId) || clients.findById(clientId).isEmpty()) {
                return false;
            }
            if (grants != null && claims.getJWTID() != null && grants.isAccessTokenRevoked(claims.getJWTID())) {
                return false;
            }
            if (!(claims.getClaim("grant_id") instanceof String grantId)) {
                return true;
            }
            return grants != null && users != null && !grants.isGrantRevoked(grantId)
                    && users.findBySubject(claims.getSubject())
                            .filter(u -> u.acceptsLoginFrom(loginAt(claims))).isPresent();
        });
    }

    private static Instant loginAt(JWTClaimsSet claims) {
        return claims.getClaim(LOGIN_AT) instanceof Number ms ? Instant.ofEpochMilli(ms.longValue())
                : claims.getIssueTime().toInstant();
    }
}
