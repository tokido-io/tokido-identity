package io.tokido.identity.federation;

import org.apiguardian.api.API;

import java.net.URI;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * An OpenID Connect provider users can log in with. Register your provider there as a client, with the redirect URI
 * {@code <your issuer>/login/callback/<id>}.
 *
 * @param id           short name of letters, digits, {@code -} and {@code _}, e.g. {@code google}; non-null
 * @param label        button text, e.g. {@code Sign in with Google}; non-null
 * @param issuer       issuer URL exactly as the provider publishes it; https, or http on loopback; non-null
 * @param clientId     your client id there; non-null
 * @param clientSecret your client secret there, or null for a public client
 * @param scopes       scopes to request; {@code openid} is always added; non-null, immutable
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public record UpstreamProvider(String id, String label, URI issuer, String clientId, String clientSecret,
                               Set<String> scopes) {

    public UpstreamProvider {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(label, "label");
        Objects.requireNonNull(clientId, "clientId");
        requireSecure(Objects.requireNonNull(issuer, "issuer"));
        Set<String> all = new LinkedHashSet<>(Set.of("openid"));
        all.addAll(Objects.requireNonNull(scopes, "scopes"));
        scopes = Set.copyOf(all);
    }

    /** A provider asked for {@code openid profile email}. */
    public UpstreamProvider(String id, String label, URI issuer, String clientId, String clientSecret) {
        this(id, label, issuer, clientId, clientSecret, Set.of("openid", "profile", "email"));
    }

    static URI requireSecure(URI uri) {
        String host = uri.getHost();
        boolean loopback = "localhost".equals(host) || "127.0.0.1".equals(host) || "[::1]".equals(host);
        if (host == null || !("https".equals(uri.getScheme()) || "http".equals(uri.getScheme()) && loopback)) {
            throw new IllegalArgumentException("must be an https URL, or http on loopback: " + uri);
        }
        return uri;
    }

    /** Never prints the client secret. */
    @Override
    public String toString() {
        return "UpstreamProvider[id=" + id + ", issuer=" + issuer + ", clientId=" + clientId + "]";
    }
}
