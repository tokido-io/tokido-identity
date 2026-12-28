package io.tokido.identity.engine;

import io.tokido.identity.authn.AuthnStep;
import io.tokido.identity.claims.ClaimsEnricher;
import io.tokido.identity.client.ClientAuthenticationMethod;
import io.tokido.identity.client.ClientStore;
import io.tokido.identity.client.SecretHasher;
import io.tokido.identity.config.DiscoveryConfig;
import io.tokido.identity.consent.ConsentStore;
import io.tokido.identity.engine.authn.PasswordAuthnStep;
import io.tokido.identity.engine.authn.Pbkdf2PasswordHasher;
import io.tokido.identity.engine.authorize.AuthorizationEndpoint;
import io.tokido.identity.engine.client.ClientAuthenticator;
import io.tokido.identity.engine.grant.AuthorizationCodeGrantHandler;
import io.tokido.identity.engine.grant.JwtTokenMinter;
import io.tokido.identity.engine.grant.ClientCredentialsGrantHandler;
import io.tokido.identity.engine.grant.GrantRegistry;
import io.tokido.identity.engine.grant.RefreshTokenGrantHandler;
import io.tokido.identity.engine.grant.TokenEndpoint;
import io.tokido.identity.engine.grant.TokenResult;
import io.tokido.identity.engine.grant.UserTokens;
import io.tokido.identity.engine.management.ActiveTokens;
import io.tokido.identity.engine.management.TokenManagementEndpoint;
import io.tokido.identity.engine.signing.OwnTokens;
import io.tokido.identity.engine.userinfo.ScopeClaims;
import io.tokido.identity.engine.userinfo.UserInfoEndpoint;
import io.tokido.identity.engine.userinfo.UserInfoResult;
import io.tokido.identity.engine.util.RandomTokens;
import io.tokido.identity.event.EventListener;
import io.tokido.identity.grant.GrantHandler;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.grant.TokenMinter;
import io.tokido.identity.key.EncryptionKeyStore;
import io.tokido.identity.key.KeyStore;
import io.tokido.identity.protocol.DiscoveryDocument;
import io.tokido.identity.protocol.JsonWebKeySet;
import io.tokido.identity.signing.TokenSigner;
import io.tokido.identity.user.PasswordHasher;
import io.tokido.identity.user.UserStore;
import org.apiguardian.api.API;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * The framework-free, deterministic protocol engine. Serves discovery and JWKS and,
 * when wired via {@link #builder()}, the token endpoint, the interactive authorization endpoint and UserInfo.
 * The injected {@link Clock} is the single time source (no wall-clock calls anywhere in the engine).
 *
 * <p>The legacy three-argument constructor wires a discovery/JWKS-only engine; its
 * {@link #token} method is unavailable and discovery advertises no grant types or
 * token-endpoint auth methods (feature-derived: nothing is wired).
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.1.0")
public final class IdentityEngine {

    private final DiscoveryConfig config;
    private final KeyStore keyStore;
    private final Clock clock;
    private final TokenEndpoint tokenEndpoint; // null when discovery/JWKS-only
    private final List<String> grantTypesSupported;
    private final List<String> tokenEndpointAuthMethodsSupported;
    private final AuthorizationEndpoint authorizationEndpoint; // null when interactive login is not wired
    private final UserInfoEndpoint userInfoEndpoint; // null together with authorizationEndpoint
    private final ScopeClaims scopeClaims; // null together with authorizationEndpoint
    private final TokenManagementEndpoint tokenManagement; // null when discovery/JWKS-only

    /** Discovery/JWKS-only engine (no token endpoint). */
    public IdentityEngine(DiscoveryConfig config, KeyStore keyStore, Clock clock) {
        this(config, keyStore, clock, null, List.of(), List.of(), null, null, null, null);
    }

    private IdentityEngine(DiscoveryConfig config, KeyStore keyStore, Clock clock,
                           TokenEndpoint tokenEndpoint, List<String> grantTypesSupported,
                           List<String> tokenEndpointAuthMethodsSupported,
                           AuthorizationEndpoint authorizationEndpoint, UserInfoEndpoint userInfoEndpoint,
                           ScopeClaims scopeClaims, TokenManagementEndpoint tokenManagement) {
        this.config = Objects.requireNonNull(config, "config");
        this.keyStore = Objects.requireNonNull(keyStore, "keyStore");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.tokenEndpoint = tokenEndpoint;
        this.grantTypesSupported = List.copyOf(grantTypesSupported);
        this.tokenEndpointAuthMethodsSupported = List.copyOf(tokenEndpointAuthMethodsSupported);
        this.authorizationEndpoint = authorizationEndpoint;
        this.userInfoEndpoint = userInfoEndpoint;
        this.scopeClaims = scopeClaims;
        this.tokenManagement = tokenManagement;
    }

    public static Builder builder() {
        return new Builder();
    }

    public DiscoveryDocument discovery() {
        Map<String, Object> more = new LinkedHashMap<>();
        if (authorizationEndpoint != null) {
            more.put("authorization_response_iss_parameter_supported", true);
            more.put("claims_parameter_supported", true);
            more.put("end_session_endpoint", Discovery.endpoint(config.issuer(), "end_session").toString());
            if (!authorizationEndpoint.acrValues().isEmpty()) {
                more.put("acr_values_supported", authorizationEndpoint.acrValues());
            }
        }
        if (tokenManagement != null) {
            // Introspection is not open to public clients.
            more.put("introspection_endpoint", Discovery.endpoint(config.issuer(), "introspect").toString());
            more.put("introspection_endpoint_auth_methods_supported",
                    tokenEndpointAuthMethodsSupported.stream().filter(m -> !m.equals("none")).toList());
            if (tokenManagement.supportsRevocation()) {
                more.put("revocation_endpoint", Discovery.endpoint(config.issuer(), "revoke").toString());
                more.put("revocation_endpoint_auth_methods_supported", tokenEndpointAuthMethodsSupported);
            }
        }
        return Discovery.build(config, keyStore, grantTypesSupported, tokenEndpointAuthMethodsSupported,
                scopeClaims, more);
    }

    public JsonWebKeySet jwks() {
        return Jwks.from(keyStore, clock.instant());
    }

    public String discoveryJson() {
        return Json.write(discovery().toOrderedMap());
    }

    public String jwksJson() {
        return Json.write(jwks());
    }

    /**
     * Handle a token-endpoint request.
     *
     * @param authorizationHeader the raw {@code Authorization} header value, or null
     * @param formParams          the parsed {@code application/x-www-form-urlencoded} body
     * @return the total token result (success or typed error)
     * @throws IllegalStateException if this engine was not built with a token endpoint
     */
    public TokenResult token(String authorizationHeader, Map<String, String> formParams) {
        if (tokenEndpoint == null) {
            throw new IllegalStateException("token endpoint not configured; build via IdentityEngine.builder()");
        }
        return tokenEndpoint.handle(authorizationHeader, formParams);
    }

    /**
     * The authorization endpoint, present if a {@code UserStore}, {@code GrantStore} and
     * {@code EncryptionKeyStore} were configured.
     */
    public Optional<AuthorizationEndpoint> authorization() {
        return Optional.ofNullable(authorizationEndpoint);
    }

    /**
     * Handle a UserInfo request.
     *
     * @throws IllegalStateException if {@link #authorization()} is empty
     */
    public UserInfoResult userInfo(String accessToken) {
        if (userInfoEndpoint == null) {
            throw new IllegalStateException("UserInfo needs a userStore, grantStore and encryptionKeyStore");
        }
        return userInfoEndpoint.handle(accessToken);
    }

    /** Introspection and revocation; empty if this engine issues no tokens. */
    public Optional<TokenManagementEndpoint> tokenManagement() {
        return Optional.ofNullable(tokenManagement);
    }

    /** The issuer identifier. */
    public URI issuer() {
        return config.issuer();
    }

    public Clock clock() {
        return clock;
    }

    // package-private: for cross-instance signing tests only; not public API.
    io.tokido.identity.key.SigningKey currentForTest() {
        return keyStore.currentSigningKey();
    }

    /** Builder for a token-issuing engine. Collaborators grow per increment. */
    public static final class Builder {

        private DiscoveryConfig config;
        private KeyStore keyStore;
        private Clock clock = Clock.systemUTC();
        private TokenSigner tokenSigner;
        private ClientStore clientStore;
        private SecretHasher secretHasher;
        private List<GrantHandler> grantHandlers;
        private final List<GrantHandler> extraGrantHandlers = new ArrayList<>();
        private final List<AuthnStep> extraAuthnSteps = new ArrayList<>();
        private final List<EventListener> eventListeners = new ArrayList<>();
        private List<ClaimsEnricher> claimsEnrichers = List.of();
        private Duration accessTokenTtl = Duration.ofHours(1);
        private Set<String> tokenAudiences;
        private Supplier<String> jtiSource = () -> UUID.randomUUID().toString();
        private Set<ClientAuthenticationMethod> tokenEndpointAuthMethods;
        private UserStore userStore;
        private GrantStore grantStore;
        private EncryptionKeyStore encryptionKeyStore;
        private PasswordHasher passwordHasher;
        private List<AuthnStep> authnSteps;
        private Supplier<String> secretSource = new RandomTokens();
        private Duration idTokenTtl = Duration.ofMinutes(5);
        private Duration codeTtl = Duration.ofMinutes(1);
        private Duration interactionTtl = Duration.ofMinutes(15);
        private Duration refreshTokenTtl = Duration.ofDays(30);
        private Duration sessionTtl = Duration.ofHours(8);

        private Map<String, Set<String>> scopeClaims = Map.of();

        private ConsentStore consentStore;

        private Builder() {
        }

        public Builder discoveryConfig(DiscoveryConfig config) {
            this.config = config;
            return this;
        }

        public Builder keyStore(KeyStore keyStore) {
            this.keyStore = keyStore;
            return this;
        }

        public Builder clock(Clock clock) {
            this.clock = clock;
            return this;
        }

        public Builder tokenSigner(TokenSigner tokenSigner) {
            this.tokenSigner = tokenSigner;
            return this;
        }

        public Builder clientStore(ClientStore clientStore) {
            this.clientStore = clientStore;
            return this;
        }

        public Builder secretHasher(SecretHasher secretHasher) {
            this.secretHasher = secretHasher;
            return this;
        }

        /** Add a grant type to the built-in ones. */
        public Builder register(GrantHandler grantHandler) {
            extraGrantHandlers.add(Objects.requireNonNull(grantHandler, "grantHandler"));
            return this;
        }

        /** Add a login step after the existing ones. */
        public Builder register(AuthnStep authnStep) {
            extraAuthnSteps.add(Objects.requireNonNull(authnStep, "authnStep"));
            return this;
        }

        /** Add a claims enricher after the existing ones. */
        public Builder register(ClaimsEnricher claimsEnricher) {
            List<ClaimsEnricher> all = new ArrayList<>(claimsEnrichers);
            all.add(Objects.requireNonNull(claimsEnricher, "claimsEnricher"));
            claimsEnrichers = List.copyOf(all);
            return this;
        }

        /** Add an event listener after the existing ones. */
        public Builder register(EventListener eventListener) {
            eventListeners.add(Objects.requireNonNull(eventListener, "eventListener"));
            return this;
        }

        /** Replace the built-in grant types. To add one, use {@link #register(GrantHandler)}. */
        public Builder grantHandlers(List<GrantHandler> grantHandlers) {
            this.grantHandlers = grantHandlers;
            return this;
        }

        public Builder claimsEnrichers(List<ClaimsEnricher> claimsEnrichers) {
            this.claimsEnrichers = claimsEnrichers == null ? List.of() : List.copyOf(claimsEnrichers);
            return this;
        }

        public Builder accessTokenTtl(Duration accessTokenTtl) {
            this.accessTokenTtl = accessTokenTtl;
            return this;
        }

        public Builder tokenAudiences(Set<String> tokenAudiences) {
            this.tokenAudiences = tokenAudiences;
            return this;
        }

        public Builder jtiSource(Supplier<String> jtiSource) {
            this.jtiSource = jtiSource;
            return this;
        }

        public Builder tokenEndpointAuthMethods(Set<ClientAuthenticationMethod> methods) {
            this.tokenEndpointAuthMethods = Set.copyOf(methods);
            return this;
        }

        /** End users. Together with a grant store and encryption keys this enables the authorization code flow. */
        public Builder userStore(UserStore userStore) {
            this.userStore = userStore;
            return this;
        }

        public Builder grantStore(GrantStore grantStore) {
            this.grantStore = grantStore;
            return this;
        }

        /** Remembers consent for clients that require it. Without one, their users are asked every time. */
        public Builder consentStore(ConsentStore consentStore) {
            this.consentStore = consentStore;
            return this;
        }

        /** Keys for the login and session cookies. */
        public Builder encryptionKeyStore(EncryptionKeyStore encryptionKeyStore) {
            this.encryptionKeyStore = encryptionKeyStore;
            return this;
        }

        /** Used by the built-in password step. Default: {@link Pbkdf2PasswordHasher}. */
        public Builder passwordHasher(PasswordHasher passwordHasher) {
            this.passwordHasher = passwordHasher;
            return this;
        }

        /** The login pipeline, in order. Replaces the default, which is the {@link PasswordAuthnStep} alone. */
        public Builder authnSteps(List<AuthnStep> authnSteps) {
            this.authnSteps = authnSteps == null ? null : List.copyOf(authnSteps);
            return this;
        }

        /** Source of codes, refresh tokens and CSRF tokens; must be unguessable. Replace only in tests. */
        public Builder secretSource(Supplier<String> secretSource) {
            this.secretSource = Objects.requireNonNull(secretSource, "secretSource");
            return this;
        }

        /** ID-token lifetime; default five minutes. */
        public Builder idTokenTtl(Duration idTokenTtl) {
            this.idTokenTtl = idTokenTtl;
            return this;
        }

        /** Authorization-code lifetime; default one minute. */
        public Builder codeTtl(Duration codeTtl) {
            this.codeTtl = codeTtl;
            return this;
        }

        /** How long after a login its refresh tokens work, however often they are used; default 30 days. */
        public Builder refreshTokenTtl(Duration refreshTokenTtl) {
            this.refreshTokenTtl = refreshTokenTtl;
            return this;
        }

        /** Time the user has to log in; default 15 minutes. */
        public Builder interactionTtl(Duration interactionTtl) {
            this.interactionTtl = interactionTtl;
            return this;
        }

        /** Absolute lifetime of a login session; default 8 hours. */
        public Builder sessionTtl(Duration sessionTtl) {
            this.sessionTtl = sessionTtl;
            return this;
        }

        /** User claims released by custom scopes, in addition to the standard OpenID Connect ones. */
        public Builder scopeClaims(Map<String, Set<String>> scopeClaims) {
            this.scopeClaims = Map.copyOf(scopeClaims);
            return this;
        }

        public IdentityEngine build() {
            Objects.requireNonNull(config, "config");
            Objects.requireNonNull(keyStore, "keyStore");
            Objects.requireNonNull(tokenSigner, "tokenSigner");
            Objects.requireNonNull(clientStore, "clientStore");
            Objects.requireNonNull(secretHasher, "secretHasher");

            boolean interactive = userStore != null && grantStore != null && encryptionKeyStore != null;
            // A grant store alone is fine: it makes tokens of machine clients revocable.
            if (!interactive && (userStore != null || encryptionKeyStore != null)) {
                throw new IllegalStateException("the authorization code flow needs all of userStore, grantStore and "
                        + "encryptionKeyStore; missing:" + (userStore == null ? " userStore" : "")
                        + (grantStore == null ? " grantStore" : "")
                        + (encryptionKeyStore == null ? " encryptionKeyStore" : ""));
            }
            Events events = new Events(eventListeners);
            ScopeClaims userClaims = new ScopeClaims(scopeClaims);
            List<GrantHandler> handlers = new ArrayList<>();
            if (grantHandlers != null) {
                handlers.addAll(grantHandlers);
            } else {
                handlers.add(new ClientCredentialsGrantHandler());
                if (interactive) {
                    UserTokens userTokens = new UserTokens(grantStore, secretSource, refreshTokenTtl, userClaims,
                            events);
                    handlers.add(new AuthorizationCodeGrantHandler(grantStore, userStore, userTokens, clock));
                    handlers.add(new RefreshTokenGrantHandler(grantStore, userStore, userTokens, clock));
                }
            }
            handlers.addAll(extraGrantHandlers);
            Set<String> audiences = tokenAudiences == null
                    ? Set.of(config.issuer().toString())
                    : Set.copyOf(tokenAudiences);

            TokenMinter minter = new JwtTokenMinter(tokenSigner, keyStore, config, clock,
                    accessTokenTtl, idTokenTtl, audiences, jtiSource, claimsEnrichers);
            ClientAuthenticator authenticator = new ClientAuthenticator(clientStore, secretHasher);
            GrantRegistry registry = new GrantRegistry(handlers);
            TokenEndpoint endpoint = new TokenEndpoint(authenticator, registry, minter, events, clock);

            List<String> grantTypes = List.copyOf(registry.grantTypes());
            Set<ClientAuthenticationMethod> methods = tokenEndpointAuthMethods != null ? tokenEndpointAuthMethods
                    : interactive ? Set.of(ClientAuthenticationMethod.values())
                    : Set.of(ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
                            ClientAuthenticationMethod.CLIENT_SECRET_POST);
            List<String> authMethods = methods.stream()
                    .map(ClientAuthenticationMethod::wireValue).sorted().toList();

            OwnTokens ownTokens = new OwnTokens(config.issuer(), keyStore, clock);
            ActiveTokens activeTokens = new ActiveTokens(ownTokens, clientStore, grantStore, userStore, clock);
            TokenManagementEndpoint management = new TokenManagementEndpoint(authenticator, activeTokens, ownTokens,
                    grantStore, events, clock);
            if (!interactive) {
                return new IdentityEngine(config, keyStore, clock, endpoint, grantTypes, authMethods, null, null, null,
                        management);
            }
            UserInfoEndpoint userInfo = new UserInfoEndpoint(config.issuer(), activeTokens, userStore, userClaims);
            return new IdentityEngine(config, keyStore, clock, endpoint, grantTypes, authMethods,
                    authorizationEndpoint(userClaims, events), userInfo, userClaims, management);
        }

        private AuthorizationEndpoint authorizationEndpoint(ScopeClaims userClaims, Events events) {
            List<AuthnStep> steps = new ArrayList<>(authnSteps != null ? authnSteps : List.of(new PasswordAuthnStep(userStore,
                    passwordHasher != null ? passwordHasher : new Pbkdf2PasswordHasher())));
            steps.addAll(extraAuthnSteps);
            return new AuthorizationEndpoint(new AuthorizationEndpoint.Config(config.issuer(),
                    Discovery.endpoint(config.issuer(), "login"),
                    Discovery.endpoint(config.issuer(), "login/callback"),
                    clientStore, userStore, grantStore, consentStore, encryptionKeyStore, List.copyOf(steps),
                    new IdTokenHints(config.issuer(), keyStore, clock), userClaims, events, clock, secretSource,
                    codeTtl, interactionTtl, sessionTtl));
        }
    }
}
