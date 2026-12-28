package io.tokido.identity.jdbc;

import io.tokido.identity.engine.Json;
import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.apiguardian.api.API;

import javax.sql.DataSource;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Map;
import java.util.Optional;

/**
 * {@link UserStore} in the table {@code tokido_user}, for applications without a user table of their own. Usernames
 * are matched exactly.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.8.0")
public final class JdbcUserStore implements UserStore {

    private final Jdbc jdbc;

    public JdbcUserStore(DataSource dataSource) {
        this.jdbc = new Jdbc(dataSource);
    }

    @Override
    public Optional<User> findBySubject(String subject) {
        return jdbc.find("select * from tokido_user where subject = ?", JdbcUserStore::map, subject);
    }

    @Override
    public Optional<User> findByUsername(String username) {
        return jdbc.find("select * from tokido_user where username = ?", JdbcUserStore::map, username);
    }

    /**
     * Create the user, or replace the one with the same subject.
     *
     * @throws IllegalStateException if another user has this username
     */
    public void save(User user) {
        jdbc.updateOrInsert("""
                        update tokido_user set username = ?, password_hash = ?, enabled = ?, logins_valid_from = ?,
                               claims = ?
                        where subject = ?""", """
                        insert into tokido_user (username, password_hash, enabled, logins_valid_from, claims, subject)
                        values (?, ?, ?, ?, ?, ?)""",
                user.username(), user.passwordHash(), user.enabled(), user.loginsValidFrom(),
                Json.write(user.claims()), user.subject());
    }

    /** Replace only the claims of an existing user. */
    public void updateClaims(String subject, Map<String, Object> claims) {
        jdbc.update("update tokido_user set claims = ? where subject = ?", Json.write(claims), subject);
    }

    /**
     * Delete the user, their consent and their refresh tokens. Their access tokens stop passing introspection and
     * UserInfo. A user of another login provider is created again at their next login; disable them instead.
     */
    public void delete(String subject) {
        jdbc.update("delete from tokido_code where subject = ?", subject);
        jdbc.update("delete from tokido_refresh_token where subject = ?", subject);
        jdbc.update("delete from tokido_consent where subject = ?", subject);
        jdbc.update("delete from tokido_user where subject = ?", subject);
    }

    private static User map(ResultSet row) throws SQLException {
        return new User(row.getString("subject"), row.getString("username"), row.getString("password_hash"),
                row.getBoolean("enabled"), Jdbc.instant(row, "logins_valid_from"),
                Json.parse(row.getString("claims")));
    }
}
