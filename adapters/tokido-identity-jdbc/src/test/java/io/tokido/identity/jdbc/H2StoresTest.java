package io.tokido.identity.jdbc;

import io.tokido.identity.claims.ClaimsRequest;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.time.Duration;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

class H2StoresTest extends StoresTest {

    private static final DataSource DB = database("stores");

    static {
        JdbcSchema.create(DB);
    }

    private static DataSource database(String name) {
        JdbcDataSource db = new JdbcDataSource();
        db.setURL("jdbc:h2:mem:" + name + ";DB_CLOSE_DELAY=-1");
        return db;
    }

    @Override
    DataSource db() {
        return DB;
    }

    @Test
    void works_with_pools_that_disable_auto_commit() {
        DataSource manual = (DataSource) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {DataSource.class}, (proxy, method, args) -> {
                    try {
                        Object result = method.invoke(DB, args);
                        if (result instanceof Connection connection) {
                            connection.setAutoCommit(false);
                        }
                        return result;
                    } catch (InvocationTargetException e) {
                        throw e.getCause();
                    }
                });
        new JdbcGrantStore(manual, clock).revokeGrant("g", clock.now);
        assertThat(new JdbcGrantStore(DB, clock).isGrantRevoked("g")).isTrue();
    }

    @Test
    void the_schema_of_0_9_0_is_upgraded_in_place() {
        DataSource old = database("upgrade");
        Jdbc jdbc = new Jdbc(old);
        for (String statement : JdbcSchema.sql().split("-- Added in 0.10.0")[0].replaceAll("(?m)^--.*$", "").split(";")) {
            if (!statement.isBlank()) {
                jdbc.update(statement);
            }
        }
        jdbc.update("insert into tokido_refresh_token (token_hash, grant_id, client_id, scopes, subject, auth_time, amr, "
                + "granted_at, expires_at) values ('r', 'g', 'c', ?, 's', ?, ?, ?, ?)", Jdbc.list(Set.of("openid")),
                clock.now, Jdbc.list(Set.of()), clock.now, clock.now.plusSeconds(60));
        jdbc.update("insert into tokido_client (client_id, client_name, redirect_uris, grant_types, scopes, auth_methods, "
                + "require_pkce, require_consent) values ('c', 'c', ?, ?, ?, ?, true, false)", Jdbc.list(Set.of()),
                Jdbc.list(Set.of()), Jdbc.list(Set.of()), Jdbc.list(Set.of("none")));
        JdbcSchema.create(old);
        JdbcSchema.create(old);
        assertThat(new JdbcClientStore(old).findById("c").orElseThrow().postLogoutRedirectUris()).isEmpty();
        assertThat(new JdbcGrantStore(old, clock).findRefreshToken("r").orElseThrow().claims())
                .isEqualTo(ClaimsRequest.NONE);
    }

    @Test
    void missing_tables_are_reported() {
        assertThatIllegalStateException().isThrownBy(
                () -> new JdbcUserStore(database("empty")).findBySubject("x")).withMessage("database error");
    }

    @Test
    void rotation_settings_must_make_sense() {
        Duration day = Duration.ofDays(1);
        assertThatIllegalArgumentException().isThrownBy(() -> new KeyRotation(day, Duration.ofSeconds(60), day));
        assertThatIllegalArgumentException().isThrownBy(() -> new KeyRotation(day, day, day));
        assertThatIllegalArgumentException().isThrownBy(() -> new KeyRotation(day, Duration.ofHours(1), day.negated()));
    }
}
