package io.tokido.identity.jdbc;

import org.apiguardian.api.API;

import javax.sql.DataSource;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/** The tables the stores need. */
@API(status = API.Status.EXPERIMENTAL, since = "0.8.0")
public final class JdbcSchema {

    private JdbcSchema() {
    }

    /** The DDL, to copy into your own migrations. */
    public static String sql() {
        try (InputStream in = JdbcSchema.class.getResourceAsStream("schema.sql")) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("could not read schema.sql", e);
        }
    }

    /** Create missing tables, and add missing columns to tables of 0.9.0 or later. Never deletes anything. */
    public static void create(DataSource dataSource) {
        Jdbc jdbc = new Jdbc(dataSource);
        for (String statement : sql().replaceAll("(?m)^--.*$", "").split(";")) {
            if (!statement.isBlank()) {
                jdbc.update(statement);
            }
        }
    }
}
