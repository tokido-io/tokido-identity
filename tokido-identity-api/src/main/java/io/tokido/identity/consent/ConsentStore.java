package io.tokido.identity.consent;

import org.apiguardian.api.API;

import java.util.Optional;

/**
 * Storage SPI for remembered consent. Optional: without one, users are asked every time.
 *
 * <p>Deleting an entry makes the user be asked again; it does not end tokens already issued.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.5.0")
public interface ConsentStore {

    /** The consent of this user for this client, if any. */
    Optional<Consent> find(String subject, String clientId);

    /** Store consent, replacing what the same user allowed the same client before. */
    void save(Consent consent);
}
