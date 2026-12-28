package io.tokido.identity.jdbc;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.condition.EnabledIf;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import javax.sql.DataSource;

/** Needs Docker. Skipped without it, except on CI, where that is an error. */
@Testcontainers
@EnabledIf("dockerExpected")
class PostgresStoresTest extends StoresTest {

    @Container
    private static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17-alpine");
    private static final PGSimpleDataSource DB = new PGSimpleDataSource();

    static boolean dockerExpected() {
        return System.getenv("CI") != null || DockerClientFactory.instance().isDockerAvailable();
    }

    @BeforeAll
    static void connect() {
        DB.setUrl(POSTGRES.getJdbcUrl());
        DB.setUser(POSTGRES.getUsername());
        DB.setPassword(POSTGRES.getPassword());
        JdbcSchema.create(DB);
    }

    @Override
    DataSource db() {
        return DB;
    }
}
