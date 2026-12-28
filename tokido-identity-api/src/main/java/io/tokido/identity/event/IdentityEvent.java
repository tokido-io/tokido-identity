package io.tokido.identity.event;

import io.tokido.identity.grant.OAuthError;
import org.apiguardian.api.API;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;

/**
 * Something security-relevant that happened. Events never carry tokens, codes, secrets or passwords.
 *
 * <p>New event types may be added in any release; ignore the ones you do not know.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.6.0")
public interface IdentityEvent {

    /** When it happened. */
    Instant at();

    /**
     * A user completed a login, not counting single sign-on from an existing session.
     *
     * @param amr authentication methods used
     */
    record LoginSucceeded(Instant at, String clientId, String subject, Set<String> amr) implements IdentityEvent {
        public LoginSucceeded {
            require(at, clientId);
            Objects.requireNonNull(subject, "subject");
            amr = Set.copyOf(amr);
        }
    }

    /**
     * A login step rejected what the user submitted, or denied the login.
     *
     * @param step    id of the {@link io.tokido.identity.authn.AuthnStep}
     * @param subject the user if an earlier step had already identified them, else null
     * @param reason  the step's error code or reason; {@code different_user} or {@code unmet_acr} if the login worked
     *                but is not the one the client demanded
     */
    record LoginFailed(Instant at, String clientId, String step, String subject, String reason)
            implements IdentityEvent {
        public LoginFailed {
            require(at, clientId);
            Objects.requireNonNull(step, "step");
        }
    }

    /** A user answered the consent page. */
    record ConsentAnswered(Instant at, String clientId, String subject, Set<String> scopes, boolean allowed)
            implements IdentityEvent {
        public ConsentAnswered {
            require(at, clientId);
            Objects.requireNonNull(subject, "subject");
            scopes = Set.copyOf(scopes);
        }
    }

    /**
     * A user ended their login session. Refresh tokens of the session keep working until they are revoked.
     *
     * @param clientId the client that asked for it, or null if it did not say
     */
    record LoggedOut(Instant at, String clientId, String subject) implements IdentityEvent {
        public LoggedOut {
            Objects.requireNonNull(at, "at");
            Objects.requireNonNull(subject, "subject");
        }
    }

    /** The token endpoint issued tokens. */
    record TokenIssued(Instant at, String clientId, String grantType, Set<String> scopes) implements IdentityEvent {
        public TokenIssued {
            require(at, clientId);
            Objects.requireNonNull(grantType, "grantType");
            scopes = Set.copyOf(scopes);
        }
    }

    /**
     * The token, introspection or revocation endpoint refused a request.
     *
     * @param clientId the authenticated client, or null if authentication failed
     */
    record TokenRefused(Instant at, String clientId, OAuthError error) implements IdentityEvent {
        public TokenRefused {
            Objects.requireNonNull(at, "at");
            Objects.requireNonNull(error, "error");
        }
    }

    /**
     * A client gave up a token.
     *
     * @param tokenType {@code access_token}, or {@code refresh_token}, which ends the whole login
     */
    record TokenRevoked(Instant at, String clientId, String subject, String tokenType) implements IdentityEvent {
        public TokenRevoked {
            require(at, clientId);
            Objects.requireNonNull(subject, "subject");
            Objects.requireNonNull(tokenType, "tokenType");
        }
    }

    /**
     * A code or refresh token was used a second time, which suggests theft. All tokens of the login are now revoked.
     *
     * @param grantType {@code authorization_code} or {@code refresh_token}
     */
    record ReuseDetected(Instant at, String clientId, String subject, String grantId, String grantType)
            implements IdentityEvent {
        public ReuseDetected {
            require(at, clientId);
            Objects.requireNonNull(subject, "subject");
            Objects.requireNonNull(grantId, "grantId");
            Objects.requireNonNull(grantType, "grantType");
        }
    }

    private static void require(Instant at, String clientId) {
        Objects.requireNonNull(at, "at");
        Objects.requireNonNull(clientId, "clientId");
    }
}
