package io.tokido.identity.authn;

import org.apiguardian.api.API;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;

/**
 * The fact that a user authenticated.
 *
 * @param subject  the user's {@code sub}; non-null, non-blank
 * @param authTime when the user actively authenticated ({@code auth_time}); non-null
 * @param acr      authentication context class reached ({@code acr}), or null
 * @param amr      methods used ({@code amr}, RFC 8176), e.g. {@code pwd}; non-null, immutable
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public record Authentication(String subject, Instant authTime, String acr, Set<String> amr) {
    public Authentication {
        Objects.requireNonNull(subject, "subject");
        if (subject.isBlank()) {
            throw new IllegalArgumentException("subject must not be blank");
        }
        Objects.requireNonNull(authTime, "authTime");
        amr = amr == null ? Set.of() : Set.copyOf(amr);
    }
}
