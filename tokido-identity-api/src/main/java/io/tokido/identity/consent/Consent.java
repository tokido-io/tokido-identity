package io.tokido.identity.consent;

import org.apiguardian.api.API;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;

/**
 * A user's permission for a client to act with certain scopes.
 *
 * @param subject   the user; non-null
 * @param clientId  the client; non-null
 * @param scopes    every scope the user has allowed so far; non-null, immutable
 * @param grantedAt when the user last allowed something; non-null
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.5.0")
public record Consent(String subject, String clientId, Set<String> scopes, Instant grantedAt) {
    public Consent {
        Objects.requireNonNull(subject, "subject");
        Objects.requireNonNull(clientId, "clientId");
        scopes = Set.copyOf(Objects.requireNonNull(scopes, "scopes"));
        Objects.requireNonNull(grantedAt, "grantedAt");
    }
}
