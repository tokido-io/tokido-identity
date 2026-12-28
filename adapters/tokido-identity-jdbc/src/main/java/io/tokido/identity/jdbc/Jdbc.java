package io.tokido.identity.jdbc;

import io.tokido.identity.claims.ClaimsRequest;
import io.tokido.identity.authn.Authentication;
import io.tokido.identity.engine.Json;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/** Runs each statement on its own connection and commits it at once. */
final class Jdbc {

    interface RowMapper<T> {
        T map(ResultSet row) throws SQLException;
    }

    private interface Action<T> {
        T run(PreparedStatement statement) throws SQLException;
    }

    private final DataSource dataSource;

    Jdbc(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
    }

    int update(String sql, Object... args) {
        try {
            return execute(sql, PreparedStatement::executeUpdate, args);
        } catch (SQLException e) {
            throw failed(e);
        }
    }

    /** @return false if a row with the same key exists */
    boolean insert(String sql, Object... args) {
        try {
            execute(sql, PreparedStatement::executeUpdate, args);
            return true;
        } catch (SQLException e) {
            if ("23505".equals(e.getSQLState())) {
                return false;
            }
            throw failed(e);
        }
    }

    /** Portable upsert. Both statements take the same arguments in the same order. */
    void updateOrInsert(String update, String insert, Object... args) {
        // The second update covers another instance inserting the row in between.
        if (update(update, args) == 0 && !insert(insert, args) && update(update, args) == 0) {
            throw new IllegalStateException("conflicting concurrent changes, or a unique value is already taken");
        }
    }

    <T> List<T> query(String sql, RowMapper<T> mapper, Object... args) {
        try {
            return execute(sql, statement -> {
                List<T> result = new ArrayList<>();
                try (ResultSet rows = statement.executeQuery()) {
                    while (rows.next()) {
                        result.add(mapper.map(rows));
                    }
                }
                return result;
            }, args);
        } catch (SQLException e) {
            throw failed(e);
        }
    }

    <T> Optional<T> find(String sql, RowMapper<T> mapper, Object... args) {
        return query(sql, mapper, args).stream().findFirst();
    }

    private <T> T execute(String sql, Action<T> action, Object... args) throws SQLException {
        try (Connection connection = dataSource.getConnection()) {
            boolean autoCommit = connection.getAutoCommit();
            if (!autoCommit) {
                connection.setAutoCommit(true);
            }
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                for (int i = 0; i < args.length; i++) {
                    statement.setObject(i + 1, args[i] instanceof Instant t ? t.atOffset(ZoneOffset.UTC) : args[i]);
                }
                return action.run(statement);
            } finally {
                if (!autoCommit) {
                    connection.setAutoCommit(false);
                }
            }
        }
    }

    private static IllegalStateException failed(SQLException e) {
        return new IllegalStateException("database error", e);
    }

    static Instant instant(ResultSet row, String column) throws SQLException {
        OffsetDateTime value = row.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }

    static String list(Collection<String> values) {
        return Json.write(Map.of("v", List.copyOf(new TreeSet<>(values))));
    }

    @SuppressWarnings("unchecked")
    static Set<String> set(ResultSet row, String column) throws SQLException {
        return new LinkedHashSet<>((List<String>) Json.parse(row.getString(column)).get("v"));
    }

    static Authentication authentication(ResultSet row) throws SQLException {
        return new Authentication(row.getString("subject"), instant(row, "auth_time"), row.getString("acr"),
                set(row, "amr"));
    }

    /** @return null for the usual case that no claims were requested one by one */
    static String claims(ClaimsRequest claims) {
        return claims.equals(ClaimsRequest.NONE) ? null : Json.write(new TreeMap<>(Map.of(
                "id_token", claims.idToken().stream().sorted().toList(),
                "userinfo", claims.userInfo().stream().sorted().toList())));
    }

    @SuppressWarnings("unchecked")
    static ClaimsRequest claims(ResultSet row) throws SQLException {
        String json = row.getString("requested_claims");
        if (json == null) {
            return ClaimsRequest.NONE;
        }
        Map<String, Object> claims = Json.parse(json);
        return new ClaimsRequest(Set.copyOf((List<String>) claims.get("userinfo")),
                Set.copyOf((List<String>) claims.get("id_token")));
    }
}
