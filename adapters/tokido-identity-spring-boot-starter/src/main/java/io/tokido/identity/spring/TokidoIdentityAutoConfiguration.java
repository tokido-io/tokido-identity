package io.tokido.identity.spring;

import io.tokido.identity.authn.AuthnStep;
import io.tokido.identity.claims.ClaimsEnricher;
import io.tokido.identity.client.ClientStore;
import io.tokido.identity.client.SecretHasher;
import io.tokido.identity.config.DiscoveryConfig;
import io.tokido.identity.consent.ConsentStore;
import io.tokido.identity.dev.InMemoryClientStore;
import io.tokido.identity.dev.InMemoryConsentStore;
import io.tokido.identity.dev.InMemoryEncryptionKeyStore;
import io.tokido.identity.dev.InMemoryGrantStore;
import io.tokido.identity.dev.InMemoryKeyStore;
import io.tokido.identity.engine.IdentityEngine;
import io.tokido.identity.engine.authn.PasswordAuthnStep;
import io.tokido.identity.engine.authn.Pbkdf2PasswordHasher;
import io.tokido.identity.engine.client.Pbkdf2SecretHasher;
import io.tokido.identity.engine.signing.NimbusTokenSigner;
import io.tokido.identity.event.EventListener;
import io.tokido.identity.grant.GrantHandler;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.http.DefaultInteractionRenderer;
import io.tokido.identity.http.InteractionRenderer;
import io.tokido.identity.http.Router;
import io.tokido.identity.key.EncryptionKeyStore;
import io.tokido.identity.key.KeyStore;
import io.tokido.identity.signing.TokenSigner;
import io.tokido.identity.user.PasswordHasher;
import io.tokido.identity.user.UserStore;
import jakarta.servlet.http.HttpServletRequest;
import org.apiguardian.api.API;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.servlet.HandlerExecutionChain;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.handler.SimpleUrlHandlerMapping;

import java.net.URI;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Wires the Tokido engine and its endpoints. The interactive endpoints ({@code /authorize}, {@code /login}) are
 * enabled by defining a {@link UserStore} bean.
 */
@AutoConfiguration
@EnableConfigurationProperties(TokidoIdentityProperties.class)
@API(status = API.Status.INTERNAL, since = "0.1.0")
public class TokidoIdentityAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public Clock tokidoClock() {
        return Clock.systemUTC();
    }

    /** Default signer; RS256 compact-JWS via Nimbus. Always on the classpath (engine dependency). */
    @Bean
    @ConditionalOnMissingBean
    public TokenSigner tokidoTokenSigner() {
        return new NimbusTokenSigner();
    }

    /** Default secret hasher; PBKDF2-HMAC-SHA256. Always on the classpath (engine dependency). */
    @Bean
    @ConditionalOnMissingBean
    public SecretHasher tokidoSecretHasher() {
        return new Pbkdf2SecretHasher();
    }

    /** Default password hasher; PBKDF2-HMAC-SHA256, 600,000 iterations. */
    @Bean
    @ConditionalOnMissingBean
    public PasswordHasher tokidoPasswordHasher() {
        return new Pbkdf2PasswordHasher();
    }

    /** Default login, consent and error pages. */
    @Bean
    @ConditionalOnMissingBean
    public InteractionRenderer tokidoInteractionRenderer() {
        return new DefaultInteractionRenderer();
    }

    /** The built-in username and password step, before steps with a positive {@code @Order} or none. Replace it by defining a {@link PasswordAuthnStep} bean. */
    @Bean
    @Order(0)
    @ConditionalOnBean(UserStore.class)
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "tokido.identity", name = "password-login", matchIfMissing = true)
    public PasswordAuthnStep tokidoPasswordAuthnStep(UserStore userStore, PasswordHasher passwordHasher,
                                                     TokidoIdentityProperties props) {
        return new PasswordAuthnStep(userStore, passwordHasher, props.getPasswordAcr());
    }

    /** Dev fallbacks for the stores of the interactive flow; only relevant once there is a {@link UserStore}. */
    @ConditionalOnClass(InMemoryGrantStore.class)
    @ConditionalOnBean(UserStore.class)
    static class DevInteractiveConfiguration {

        @Bean
        @ConditionalOnMissingBean
        @ConditionalOnProperty(prefix = "tokido.identity", name = "dev-keys", havingValue = "true")
        EncryptionKeyStore tokidoEncryptionKeyStore(Clock clock) {
            return new InMemoryEncryptionKeyStore(clock);
        }

        @Bean
        @ConditionalOnMissingBean
        GrantStore tokidoGrantStore(TokidoIdentityProperties props) {
            warnInMemory(props, "GrantStore", "codes, refresh tokens and revocations");
            return new InMemoryGrantStore();
        }

        @Bean
        @ConditionalOnMissingBean
        ConsentStore tokidoConsentStore(TokidoIdentityProperties props) {
            warnInMemory(props, "ConsentStore", "consent decisions");
            return new InMemoryConsentStore();
        }
    }

    /**
     * Dev-key fallback. tokido-identity-dev is an OPTIONAL dependency of the
     * starter, so this configuration only activates when the consumer has put
     * it on the classpath deliberately; production classpaths never carry the
     * ephemeral-key code path.
     *
     * <p>Deliberately NOT annotated {@code @Configuration}: it is processed as a
     * lite member of this auto-configuration only. A {@code @Configuration}
     * meta-{@code @Component} annotation would make it eligible for component
     * scanning, and an app scanning this package would then register it before
     * user beans, breaking {@code @ConditionalOnMissingBean} ordering.
     */
    @ConditionalOnClass(InMemoryKeyStore.class)
    static class DevKeyStoreConfiguration {

        @Bean
        @ConditionalOnMissingBean
        KeyStore tokidoKeyStore(TokidoIdentityProperties props, Clock clock) {
            if (!props.isDevKeys()) {
                throw new IllegalStateException(
                        "No KeyStore bean is defined. Provide a production KeyStore bean, or set "
                        + "tokido.identity.dev-keys=true to use the EPHEMERAL dev key (never in production).");
            }
            return InMemoryKeyStore.ephemeral(clock);
        }
    }

    /**
     * Dev client-registry fallback: an empty in-memory {@link ClientStore} so an app
     * that has the dev module on the classpath boots without registering clients.
     * Only activates when tokido-identity-dev is present and the consumer has not
     * supplied their own {@code ClientStore} (e.g. the example app registers a demo
     * client and that bean wins).
     */
    @ConditionalOnClass(InMemoryClientStore.class)
    static class DevClientStoreConfiguration {

        @Bean
        @ConditionalOnMissingBean
        ClientStore tokidoClientStore(SecretHasher secretHasher) {
            return new InMemoryClientStore(secretHasher);
        }
    }

    @Bean
    @ConditionalOnMissingBean
    public IdentityEngine tokidoIdentityEngine(TokidoIdentityProperties props,
                                               ObjectProvider<KeyStore> keyStore,
                                               ObjectProvider<ClientStore> clientStore,
                                               TokenSigner tokenSigner,
                                               SecretHasher secretHasher,
                                               ObjectProvider<ClaimsEnricher> claimsEnrichers,
                                               ObjectProvider<UserStore> userStore,
                                               ObjectProvider<GrantStore> grantStore,
                                               ObjectProvider<ConsentStore> consentStore,
                                               ObjectProvider<EncryptionKeyStore> encryptionKeyStore,
                                               ObjectProvider<AuthnStep> authnSteps,
                                               ObjectProvider<FederatedLogins> federatedLogins,
                                               ObjectProvider<GrantHandler> grantHandlers,
                                               ObjectProvider<EventListener> eventListeners,
                                               Clock clock) {
        if (props.getIssuer() == null || props.getIssuer().isBlank()) {
            throw new IllegalStateException("tokido.identity.issuer is required");
        }
        KeyStore ks = keyStore.getIfAvailable();
        if (ks == null) {
            throw new IllegalStateException(
                    "No KeyStore bean is defined and tokido-identity-dev is not on the classpath. "
                    + "Provide a production KeyStore bean, or add the optional io.tokido:tokido-identity-dev "
                    + "dependency and set tokido.identity.dev-keys=true (dev only, never in production).");
        }
        ClientStore cs = clientStore.getIfAvailable();
        if (cs == null) {
            throw new IllegalStateException(
                    "No ClientStore bean is defined and tokido-identity-dev is not on the classpath. "
                    + "Provide a production ClientStore bean, or add the optional io.tokido:tokido-identity-dev "
                    + "dependency (dev only) to get an in-memory registry.");
        }
        IdentityEngine.Builder builder = IdentityEngine.builder()
                .discoveryConfig(new DiscoveryConfig(URI.create(props.getIssuer())))
                .keyStore(ks)
                .clock(clock)
                .tokenSigner(tokenSigner)
                .clientStore(cs)
                .secretHasher(secretHasher)
                .accessTokenTtl(props.getAccessTokenTtl())
                .claimsEnrichers(claimsEnrichers.orderedStream().toList());
        grantHandlers.orderedStream().forEach(builder::register);
        eventListeners.orderedStream().forEach(builder::register);
        if (props.getTokenAudience() != null && !props.getTokenAudience().isBlank()) {
            builder.tokenAudiences(Set.of(props.getTokenAudience()));
        }
        UserStore users = userStore.getIfAvailable();
        if (users != null) {
            List<AuthnStep> steps = new ArrayList<>(authnSteps.orderedStream().toList());
            federatedLogins.ifAvailable(logins -> steps.addAll(logins.steps()));
            builder.userStore(users)
                    .grantStore(required(grantStore.getIfAvailable(), "GrantStore", "add tokido-identity-dev "
                            + "(dev only)"))
                    .consentStore(consentStore.getIfAvailable())
                    .encryptionKeyStore(required(encryptionKeyStore.getIfAvailable(), "EncryptionKeyStore",
                            "add tokido-identity-dev and set tokido.identity.dev-keys=true (dev only)"))
                    .authnSteps(steps)
                    .idTokenTtl(props.getIdTokenTtl())
                    .refreshTokenTtl(props.getRefreshTokenTtl())
                    .codeTtl(props.getCodeTtl())
                    .interactionTtl(props.getInteractionTtl())
                    .sessionTtl(props.getSessionTtl())
                    .scopeClaims(props.getScopeClaims());
        } else {
            grantStore.ifAvailable(builder::grantStore); // makes tokens of machine clients revocable
        }
        return builder.build();
    }

    private static <T> T required(T bean, String type, String alternative) {
        if (bean == null) {
            throw new IllegalStateException("A UserStore bean enables the authorization code flow, which also needs a "
                    + type + " bean. Define one, or " + alternative + ".");
        }
        return bean;
    }

    @Bean
    @ConditionalOnMissingBean
    public Router tokidoRouter(IdentityEngine engine, InteractionRenderer renderer) {
        return new Router(engine, renderer);
    }

    @Bean
    @ConditionalOnMissingBean
    public TokidoIdentityController tokidoIdentityController(Router router) {
        return new TokidoIdentityController(router);
    }

    /**
     * Maps the endpoints. They are not annotated controller methods because the paths depend on what is configured
     * (an application without interactive login keeps {@code /login} for itself), and because the router answers
     * CORS preflights that Spring would otherwise reject.
     */
    @Bean
    public HandlerMapping tokidoHandlerMapping(Router router, TokidoIdentityController controller) {
        Map<String, Object> routes = new LinkedHashMap<>();
        router.paths().forEach(path -> routes.put(path, controller));
        return new SimpleUrlHandlerMapping(routes, -1) {
            @Override
            protected HandlerExecutionChain getCorsHandlerExecutionChain(HttpServletRequest request,
                                                                         HandlerExecutionChain chain,
                                                                         CorsConfiguration config) {
                return chain;
            }
        };
    }

    private static void warnInMemory(TokidoIdentityProperties props, String type, String lost) {
        if (!props.isDevKeys()) {
            System.getLogger(TokidoIdentityAutoConfiguration.class.getName()).log(System.Logger.Level.WARNING,
                    "No " + type + " bean is defined. Using the in-memory one: not for production, because " + lost
                            + " are lost on restart and not shared between instances.");
        }
    }
}
