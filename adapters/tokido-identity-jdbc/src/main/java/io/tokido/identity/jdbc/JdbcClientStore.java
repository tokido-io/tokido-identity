package io.tokido.identity.jdbc;

import io.tokido.identity.client.ClientAuthenticationMethod;
import io.tokido.identity.client.ClientStore;
import io.tokido.identity.client.RegisteredClient;
import org.apiguardian.api.API;

import javax.sql.DataSource;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/** {@link ClientStore} in the table {@code tokido_client}. */
@API(status = API.Status.EXPERIMENTAL, since = "0.8.0")
public final class JdbcClientStore implements ClientStore {

    private final Jdbc jdbc;

    public JdbcClientStore(DataSource dataSource) {
        this.jdbc = new Jdbc(dataSource);
    }

    @Override
    public Optional<RegisteredClient> findById(String clientId) {
        return jdbc.find("select * from tokido_client where client_id = ?", row -> new RegisteredClient(
                row.getString("client_id"), row.getString("secret_hash"), row.getString("client_name"),
                Jdbc.set(row, "redirect_uris"), Jdbc.set(row, "grant_types"), Jdbc.set(row, "scopes"),
                Jdbc.set(row, "auth_methods").stream().map(ClientAuthenticationMethod::fromWire)
                        .collect(Collectors.toSet()),
                row.getBoolean("require_pkce"), row.getBoolean("require_consent"),
                row.getString("post_logout_redirect_uris") == null ? Set.of()
                        : Jdbc.set(row, "post_logout_redirect_uris")), clientId);
    }

    /** Create the client, or replace the one with the same id. */
    public void save(RegisteredClient client) {
        jdbc.updateOrInsert("""
                        update tokido_client set secret_hash = ?, client_name = ?, redirect_uris = ?, grant_types = ?,
                        scopes = ?, auth_methods = ?, require_pkce = ?, require_consent = ?,
                        post_logout_redirect_uris = ? where client_id = ?""", """
                        insert into tokido_client (secret_hash, client_name, redirect_uris, grant_types, scopes,
                        auth_methods, require_pkce, require_consent, post_logout_redirect_uris, client_id)
                        values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                client.secretHash(), client.clientName(), Jdbc.list(client.redirectUris()),
                Jdbc.list(client.allowedGrantTypes()), Jdbc.list(client.allowedScopes()),
                Jdbc.list(client.tokenEndpointAuthMethods().stream().map(ClientAuthenticationMethod::wireValue).toList()),
                client.requirePkce(), client.requireConsent(),
                Jdbc.list(client.postLogoutRedirectUris()), client.clientId());
    }

    /**
     * Delete the client with its codes, refresh tokens and remembered consent, so that a later client with the same id
     * does not inherit them. A token request that is running at that moment can still leave one behind, so better not reuse
     * the id. Its access tokens stop passing introspection and UserInfo.
     */
    public void delete(String clientId) {
        jdbc.update("delete from tokido_client where client_id = ?", clientId);
        jdbc.update("delete from tokido_code where client_id = ?", clientId);
        jdbc.update("delete from tokido_refresh_token where client_id = ?", clientId);
        jdbc.update("delete from tokido_consent where client_id = ?", clientId);
    }
}
