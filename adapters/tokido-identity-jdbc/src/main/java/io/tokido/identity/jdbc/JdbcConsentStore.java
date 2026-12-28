package io.tokido.identity.jdbc;

import io.tokido.identity.consent.Consent;
import io.tokido.identity.consent.ConsentStore;
import org.apiguardian.api.API;

import javax.sql.DataSource;
import java.util.Optional;

/** {@link ConsentStore} in the table {@code tokido_consent}. */
@API(status = API.Status.EXPERIMENTAL, since = "0.8.0")
public final class JdbcConsentStore implements ConsentStore {

    private final Jdbc jdbc;

    public JdbcConsentStore(DataSource dataSource) {
        this.jdbc = new Jdbc(dataSource);
    }

    @Override
    public Optional<Consent> find(String subject, String clientId) {
        return jdbc.find("select * from tokido_consent where subject = ? and client_id = ?",
                row -> new Consent(row.getString("subject"), row.getString("client_id"), Jdbc.set(row, "scopes"),
                        Jdbc.instant(row, "granted_at")), subject, clientId);
    }

    @Override
    public void save(Consent consent) {
        jdbc.updateOrInsert(
                "update tokido_consent set scopes = ?, granted_at = ? where subject = ? and client_id = ?",
                "insert into tokido_consent (scopes, granted_at, subject, client_id) values (?, ?, ?, ?)",
                Jdbc.list(consent.scopes()), consent.grantedAt(), consent.subject(), consent.clientId());
    }
}
