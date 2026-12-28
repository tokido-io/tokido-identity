package io.tokido.identity.federation;

import org.apiguardian.api.API;

import java.util.Optional;

/**
 * Decides which local user a {@link FederatedIdentity} is. {@link JustInTimeUsers} creates one on first login. Implement
 * your own to look up a table of linked accounts, or to admit only some users.
 *
 * <p>Do not link an existing user because the email address matches, unless you know that the other provider owns that
 * domain: whoever can set that address there would take over the account.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
@FunctionalInterface
public interface FederatedAccounts {

    /**
     * @return the subject of an existing local user, or empty to refuse the login
     */
    Optional<String> resolve(FederatedIdentity identity);
}
