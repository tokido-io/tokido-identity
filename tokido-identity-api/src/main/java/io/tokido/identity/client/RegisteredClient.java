package io.tokido.identity.client;

import org.apiguardian.api.API;

import java.net.URI;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * A client registered with the authorization server. Create instances with {@link #builder(String)}:
 * components are added as the protocol surface grows, so the canonical constructor is not stable.
 *
 * <p>A <strong>confidential</strong> client has a secret, held only in hashed form. A
 * <strong>public</strong> client (browser or native app) has none, authenticates with
 * {@link ClientAuthenticationMethod#NONE} and must always use PKCE.
 *
 * <p>Redirect URIs must be absolute and have no fragment. {@code http} is accepted for loopback hosts
 * only (RFC 9700 §2.6); private-use schemes are accepted for native apps, except schemes a browser
 * executes ({@code javascript}, {@code data}, {@code vbscript}).
 *
 * @param clientId                  unique client identifier; non-null, non-blank
 * @param secretHash                hashed secret, or null for a public client
 * @param clientName                display name for login and consent pages; non-null (defaults to the id)
 * @param redirectUris              registered redirect URIs, compared by exact string match; non-null, immutable
 * @param allowedGrantTypes         grant-type wire values this client may use; non-null, immutable
 * @param allowedScopes             scopes this client may request; non-null, immutable
 * @param tokenEndpointAuthMethods  auth methods this client may use at the token endpoint; non-null, immutable
 * @param requirePkce               whether an authorization request without PKCE is rejected
 * @param requireConsent            whether users must allow the requested scopes; meant for third-party clients
 * @param postLogoutRedirectUris    where users may be sent after a logout, compared by exact string match; non-null, immutable
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.2.0")
public record RegisteredClient(
        String clientId,
        String secretHash,
        String clientName,
        Set<String> redirectUris,
        Set<String> allowedGrantTypes,
        Set<String> allowedScopes,
        Set<ClientAuthenticationMethod> tokenEndpointAuthMethods,
        boolean requirePkce,
        boolean requireConsent,
        Set<String> postLogoutRedirectUris) {

    private static final Set<String> FORBIDDEN_SCHEMES = Set.of("javascript", "data", "vbscript", "file", "blob");

    public RegisteredClient {
        Objects.requireNonNull(clientId, "clientId");
        if (clientId.isBlank()) {
            throw new IllegalArgumentException("clientId must not be blank");
        }
        if (secretHash != null && secretHash.isBlank()) {
            throw new IllegalArgumentException("secretHash must not be blank");
        }
        clientName = clientName == null || clientName.isBlank() ? clientId : clientName;
        redirectUris = Set.copyOf(Objects.requireNonNull(redirectUris, "redirectUris"));
        redirectUris.forEach(RegisteredClient::checkRedirectUri);
        // Null for clients that a store saved before 0.10.
        postLogoutRedirectUris = postLogoutRedirectUris == null ? Set.of() : Set.copyOf(postLogoutRedirectUris);
        postLogoutRedirectUris.forEach(RegisteredClient::checkRedirectUri);
        allowedGrantTypes = Set.copyOf(Objects.requireNonNull(allowedGrantTypes, "allowedGrantTypes"));
        allowedScopes = Set.copyOf(Objects.requireNonNull(allowedScopes, "allowedScopes"));
        tokenEndpointAuthMethods =
                Set.copyOf(Objects.requireNonNull(tokenEndpointAuthMethods, "tokenEndpointAuthMethods"));
        if (secretHash == null) {
            if (!tokenEndpointAuthMethods.equals(Set.of(ClientAuthenticationMethod.NONE))) {
                throw new IllegalArgumentException("a client without a secret must use exactly the 'none' auth method");
            }
            if (!requirePkce) {
                throw new IllegalArgumentException("a public client must require PKCE");
            }
            if (allowedGrantTypes.contains("client_credentials")) {
                throw new IllegalArgumentException("a public client must not use client_credentials");
            }
        } else if (tokenEndpointAuthMethods.contains(ClientAuthenticationMethod.NONE)) {
            throw new IllegalArgumentException("a client with a secret must not use the 'none' auth method");
        }
    }

    /** Omits the secret hash. */
    @Override
    public String toString() {
        return "RegisteredClient[clientId=" + clientId + ", clientName=" + clientName + ", public=" + (secretHash == null)
                + ", grantTypes=" + allowedGrantTypes + ", scopes=" + allowedScopes + "]";
    }

    /** A client without post-logout redirect URIs. */
    public RegisteredClient(String clientId, String secretHash, String clientName, Set<String> redirectUris,
                            Set<String> allowedGrantTypes, Set<String> allowedScopes,
                            Set<ClientAuthenticationMethod> tokenEndpointAuthMethods, boolean requirePkce,
                            boolean requireConsent) {
        this(clientId, secretHash, clientName, redirectUris, allowedGrantTypes, allowedScopes,
                tokenEndpointAuthMethods, requirePkce, requireConsent, Set.of());
    }

    /** A client that needs no consent. */
    public RegisteredClient(String clientId, String secretHash, String clientName, Set<String> redirectUris,
                            Set<String> allowedGrantTypes, Set<String> allowedScopes,
                            Set<ClientAuthenticationMethod> tokenEndpointAuthMethods, boolean requirePkce) {
        this(clientId, secretHash, clientName, redirectUris, allowedGrantTypes, allowedScopes,
                tokenEndpointAuthMethods, requirePkce, false);
    }

    /** A confidential client without redirect URIs, e.g. for {@code client_credentials}. */
    public RegisteredClient(String clientId, String secretHash, Set<String> allowedGrantTypes,
                            Set<String> allowedScopes, Set<ClientAuthenticationMethod> tokenEndpointAuthMethods) {
        this(clientId, Objects.requireNonNull(secretHash, "secretHash"), null, Set.of(), allowedGrantTypes,
                allowedScopes, tokenEndpointAuthMethods, true);
    }

    /** Whether this client has no secret. */
    public boolean isPublic() {
        return secretHash == null;
    }

    public static Builder builder(String clientId) {
        return new Builder(clientId);
    }

    private static void checkRedirectUri(String value) {
        URI uri;
        try {
            uri = URI.create(value);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("redirect URI is malformed: " + value, e);
        }
        String scheme = uri.getScheme() == null ? null : uri.getScheme().toLowerCase(java.util.Locale.ROOT);
        if (scheme == null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("redirect URI must be absolute and have no fragment: " + value);
        }
        if (FORBIDDEN_SCHEMES.contains(scheme)) {
            throw new IllegalArgumentException("redirect URI scheme is not allowed: " + value);
        }
        if ((scheme.equals("https") || scheme.equals("http")) && uri.getHost() == null) {
            throw new IllegalArgumentException("redirect URI must have a host: " + value);
        }
        if (scheme.equals("http") && !Set.of("localhost", "127.0.0.1", "[::1]").contains(uri.getHost())) {
            throw new IllegalArgumentException("http redirect URI is allowed only for loopback: " + value);
        }
    }

    /**
     * Builder. A client built without {@link #secretHash} is public. Defaults: PKCE required; auth methods
     * {@code client_secret_basic} and {@code client_secret_post} for confidential clients, {@code none} for
     * public ones.
     */
    public static final class Builder {
        private final String clientId;
        private String secretHash;
        private String clientName;
        private Set<String> redirectUris = Set.of();
        private Set<String> postLogoutRedirectUris = Set.of();
        private Set<String> grantTypes = Set.of();
        private Set<String> scopes = Set.of();
        private Set<ClientAuthenticationMethod> authMethods;
        private boolean requirePkce = true;
        private boolean requireConsent;

        private Builder(String clientId) {
            this.clientId = clientId;
        }

        /** Hash of the client secret, from the configured {@link SecretHasher}. Makes the client confidential. */
        public Builder secretHash(String secretHash) {
            this.secretHash = secretHash;
            return this;
        }

        public Builder clientName(String clientName) {
            this.clientName = clientName;
            return this;
        }

        public Builder redirectUris(String... redirectUris) {
            this.redirectUris = new LinkedHashSet<>(java.util.List.of(redirectUris));
            return this;
        }

        /** Where users may be sent after a logout. */
        public Builder postLogoutRedirectUris(String... postLogoutRedirectUris) {
            this.postLogoutRedirectUris = new LinkedHashSet<>(java.util.List.of(postLogoutRedirectUris));
            return this;
        }

        public Builder grantTypes(String... grantTypes) {
            this.grantTypes = new LinkedHashSet<>(java.util.List.of(grantTypes));
            return this;
        }

        public Builder scopes(String... scopes) {
            this.scopes = new LinkedHashSet<>(java.util.List.of(scopes));
            return this;
        }

        public Builder authMethods(ClientAuthenticationMethod... authMethods) {
            this.authMethods = new LinkedHashSet<>(java.util.List.of(authMethods));
            return this;
        }

        /** Ask users before this client may act for them. Set it for clients you do not run yourself. */
        public Builder requireConsent(boolean requireConsent) {
            this.requireConsent = requireConsent;
            return this;
        }

        /** Set to false only for confidential clients that cannot send a {@code code_challenge}. */
        public Builder requirePkce(boolean requirePkce) {
            this.requirePkce = requirePkce;
            return this;
        }

        public RegisteredClient build() {
            Set<ClientAuthenticationMethod> methods = authMethods;
            if (methods == null) {
                methods = secretHash == null
                        ? Set.of(ClientAuthenticationMethod.NONE)
                        : Set.of(ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
                                ClientAuthenticationMethod.CLIENT_SECRET_POST);
            }
            return new RegisteredClient(clientId, secretHash, clientName, redirectUris, grantTypes, scopes,
                    methods, requirePkce, requireConsent, postLogoutRedirectUris);
        }
    }
}
