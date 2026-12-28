package io.tokido.identity.jdbc;

import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.time.Duration;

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
