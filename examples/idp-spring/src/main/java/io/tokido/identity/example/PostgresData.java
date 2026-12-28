package io.tokido.identity.example;

import io.tokido.identity.client.SecretHasher;
import io.tokido.identity.jdbc.JdbcClientStore;
import io.tokido.identity.jdbc.JdbcUserStore;
import io.tokido.identity.user.PasswordHasher;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

/** Puts the demo clients and user into the database. DEV ONLY. */
@Configuration
@Profile("postgres")
public class PostgresData {

    @Bean
    ApplicationRunner seed(JdbcClientStore clients, JdbcUserStore users, SecretHasher secrets,
                           PasswordHasher passwords) {
        return args -> {
            ExampleClientConfig.demoClients(secrets).forEach(clients::save);
            if (users.findBySubject(ExampleUserConfig.ALICE).isEmpty()) {
                users.save(ExampleUserConfig.alice(passwords));
            }
        };
    }
}
