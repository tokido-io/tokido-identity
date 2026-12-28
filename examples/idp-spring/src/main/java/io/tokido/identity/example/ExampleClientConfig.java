package io.tokido.identity.example;

import io.tokido.identity.client.ClientAuthenticationMethod;
import io.tokido.identity.client.ClientStore;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.client.SecretHasher;
import io.tokido.identity.dev.InMemoryClientStore;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

import java.util.List;
import java.util.Set;

/**
 * Registers demo clients: one for client_credentials, a confidential web app and a public single-page app.
 * DEV ONLY: the secrets are well-known literals and the registry is in-memory.
 */
@Configuration
@Profile("!postgres")
public class ExampleClientConfig {

    @Bean
    public ClientStore clientStore(SecretHasher hasher) {
        InMemoryClientStore store = new InMemoryClientStore(hasher);
        demoClients(hasher).forEach(store::registerHashed);
        return store;
    }

    static List<RegisteredClient> demoClients(SecretHasher hasher) {
        return List.of(new RegisteredClient(
                "demo-client",
                hasher.hash("demo-secret"),
                Set.of("client_credentials", ApiKeyGrantHandler.GRANT_TYPE),
                Set.of("read", "write"),
                Set.of(ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
                        ClientAuthenticationMethod.CLIENT_SECRET_POST)),
            RegisteredClient.builder("demo-web")
                .clientName("Demo web app")
                .secretHash(hasher.hash("demo-web-secret"))
                .redirectUris("http://localhost:9000/callback")
                .grantTypes("authorization_code", "refresh_token")
                .scopes("openid", "profile", "email", "offline_access")
                .build(),
            RegisteredClient.builder("demo-spa")
                .clientName("Demo single-page app")
                .redirectUris("http://localhost:9000/callback")
                .grantTypes("authorization_code", "refresh_token")
                .scopes("openid", "profile", "email", "offline_access")
                .build(),
            RegisteredClient.builder("demo-partner")
                .clientName("Demo partner app")
                .redirectUris("http://localhost:9000/callback")
                .grantTypes("authorization_code", "refresh_token")
                .scopes("openid", "profile", "email", "offline_access")
                .requireConsent(true)
                .build());
    }
}
