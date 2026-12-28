package io.tokido.identity.jdbc;

import io.tokido.identity.grant.AuthorizationCode;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.grant.Redemption;
import io.tokido.identity.grant.RefreshToken;
import org.apiguardian.api.API;

import javax.sql.DataSource;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

/**
 * {@link GrantStore} for any number of application instances. Deletes entries that no longer matter by itself, about
 * once an hour, while it stores new ones.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.8.0")
public final class JdbcGrantStore implements GrantStore {

    private static final System.Logger LOG = System.getLogger(JdbcGrantStore.class.getName());
    private static final Duration PURGE_INTERVAL = Duration.ofHours(1);

    private final Jdbc jdbc;
    private final Clock clock;
    private final Duration retention;
    private final AtomicReference<Instant> nextPurge = new AtomicReference<>(Instant.MIN);

    /** Keeps expired entries for a day; access tokens must not live longer than that. */
    public JdbcGrantStore(DataSource dataSource, Clock clock) {
        this(dataSource, clock, Duration.ofDays(1));
    }

    /** @param retention how long to keep expired entries; at least the lifetime of access tokens */
    public JdbcGrantStore(DataSource dataSource, Clock clock, Duration retention) {
        this.jdbc = new Jdbc(dataSource);
        this.clock = Objects.requireNonNull(clock, "clock");
        this.retention = Objects.requireNonNull(retention, "retention");
    }

    @Override
    public void saveCode(AuthorizationCode code) {
        purgeIfDue();
        jdbc.update("""
                        insert into tokido_code (code_hash, grant_id, client_id, redirect_uri, scopes, nonce,
                        code_challenge, subject, auth_time, acr, amr, issued_at, expires_at, requested_claims)
                        values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                code.codeHash(), code.grantId(), code.clientId(), code.redirectUri(), Jdbc.list(code.scopes()),
                code.nonce(), code.codeChallenge(), code.authentication().subject(), code.authentication().authTime(),
                code.authentication().acr(), Jdbc.list(code.authentication().amr()), code.issuedAt(), code.expiresAt(),
                Jdbc.claims(code.claims()));
    }

    @Override
    public Redemption<AuthorizationCode> redeemCode(String codeHash) {
        boolean first = jdbc.update("update tokido_code set redeemed = true where code_hash = ? and redeemed = false",
                codeHash) == 1;
        return redemption(first, jdbc.find("select * from tokido_code where code_hash = ?",
                row -> new AuthorizationCode(row.getString("code_hash"), row.getString("grant_id"),
                        row.getString("client_id"), row.getString("redirect_uri"), Jdbc.set(row, "scopes"),
                        row.getString("nonce"), row.getString("code_challenge"), Jdbc.authentication(row),
                        Jdbc.instant(row, "issued_at"), Jdbc.instant(row, "expires_at"), Jdbc.claims(row)), codeHash));
    }

    @Override
    public void saveRefreshToken(RefreshToken token) {
        jdbc.update("""
                        insert into tokido_refresh_token (token_hash, grant_id, client_id, scopes, subject, auth_time,
                        acr, amr, granted_at, expires_at, requested_claims)
                        values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                token.tokenHash(), token.grantId(), token.clientId(), Jdbc.list(token.scopes()),
                token.authentication().subject(), token.authentication().authTime(), token.authentication().acr(),
                Jdbc.list(token.authentication().amr()), token.grantedAt(), token.expiresAt(),
                Jdbc.claims(token.claims()));
    }

    @Override
    public Redemption<RefreshToken> redeemRefreshToken(String tokenHash) {
        boolean first = jdbc.update(
                "update tokido_refresh_token set redeemed = true where token_hash = ? and redeemed = false",
                tokenHash) == 1;
        return redemption(first, findRefreshToken(tokenHash));
    }

    @Override
    public Optional<RefreshToken> findRefreshToken(String tokenHash) {
        return jdbc.find("select * from tokido_refresh_token where token_hash = ?", JdbcGrantStore::refreshToken,
                tokenHash);
    }

    @Override
    public void revokeAccessToken(String jti, Instant expiresAt) {
        purgeIfDue();
        jdbc.insert("insert into tokido_revoked_access_token (jti, expires_at) values (?, ?)", jti, expiresAt);
    }

    @Override
    public boolean isAccessTokenRevoked(String jti) {
        return jdbc.find("select 1 from tokido_revoked_access_token where jti = ?", row -> true, jti).isPresent();
    }

    @Override
    public void revokeGrant(String grantId, Instant revokedAt) {
        jdbc.insert("insert into tokido_revoked_grant (grant_id, revoked_at) values (?, ?)", grantId, revokedAt);
    }

    @Override
    public boolean isGrantRevoked(String grantId) {
        return jdbc.find("select 1 from tokido_revoked_grant where grant_id = ?", row -> true, grantId).isPresent();
    }

    /** Delete what no longer matters. Runs by itself; public for tests and for a schedule of your own. */
    public void purge() {
        Instant now = clock.instant();
        Instant old = now.minus(retention);
        jdbc.update("delete from tokido_code where expires_at < ?", old);
        jdbc.update("delete from tokido_refresh_token where expires_at < ?", old);
        jdbc.update("delete from tokido_revoked_access_token where expires_at < ?", now);
        // A revocation must outlive every refresh token it blocks.
        jdbc.update("""
                delete from tokido_revoked_grant where revoked_at < ? and not exists (
                select 1 from tokido_refresh_token t where t.grant_id = tokido_revoked_grant.grant_id)""", old);
    }

    private void purgeIfDue() {
        Instant now = clock.instant();
        Instant due = nextPurge.get();
        if (now.isBefore(due) || !nextPurge.compareAndSet(due, now.plus(PURGE_INTERVAL))) {
            return;
        }
        try {
            purge();
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "could not delete expired grants; will retry in an hour", e);
        }
    }

    private static <T> Redemption<T> redemption(boolean first, Optional<T> value) {
        if (value.isEmpty()) {
            return new Redemption.Unknown<>();
        }
        return first ? new Redemption.Redeemed<>(value.get()) : new Redemption.Replayed<>(value.get());
    }

    private static RefreshToken refreshToken(ResultSet row) throws SQLException {
        return new RefreshToken(row.getString("token_hash"), row.getString("grant_id"), row.getString("client_id"),
                Jdbc.set(row, "scopes"), Jdbc.authentication(row), Jdbc.instant(row, "granted_at"),
                Jdbc.instant(row, "expires_at"), Jdbc.claims(row));
    }
}
