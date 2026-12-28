package io.tokido.identity.federation;

import org.apiguardian.api.API;

import java.net.URI;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;

/**
 * Who the other provider says the user is. Only {@code issuer} and {@code subject} together identify the user; an email
 * address can be unverified, change, or be given to someone else.
 *
 * @param providerId id of the {@link UpstreamProvider}; non-null
 * @param issuer     the provider's issuer; non-null
 * @param subject    the user's id at that provider; non-null
 * @param claims     claims from the ID token and UserInfo; non-null, immutable
 * @param loginAt    when handling of this login began; a new user must not get a later {@code loginsValidFrom}; non-null
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public record FederatedIdentity(String providerId, URI issuer, String subject, Map<String, Object> claims,
                                Instant loginAt) {
    public FederatedIdentity {
        Objects.requireNonNull(providerId, "providerId");
        Objects.requireNonNull(issuer, "issuer");
        Objects.requireNonNull(subject, "subject");
        claims = Map.copyOf(claims);
        Objects.requireNonNull(loginAt, "loginAt");
    }

    /** An identity that logs in now. */
    public FederatedIdentity(String providerId, URI issuer, String subject, Map<String, Object> claims) {
        this(providerId, issuer, subject, claims, Instant.now());
    }

    /** Omits the claims, which are personal data. */
    @Override
    public String toString() {
        return "FederatedIdentity[providerId=" + providerId + ", issuer=" + issuer + ", subject=" + subject + "]";
    }
}
