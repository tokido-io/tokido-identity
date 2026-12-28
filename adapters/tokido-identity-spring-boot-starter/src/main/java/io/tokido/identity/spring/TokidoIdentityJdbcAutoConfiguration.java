package io.tokido.identity.spring;

import io.tokido.identity.client.ClientStore;
import io.tokido.identity.consent.ConsentStore;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.jdbc.JdbcClientStore;
import io.tokido.identity.jdbc.JdbcConsentStore;
import io.tokido.identity.jdbc.JdbcEncryptionKeyStore;
import io.tokido.identity.jdbc.JdbcGrantStore;
import io.tokido.identity.jdbc.JdbcKeyStore;
import io.tokido.identity.jdbc.JdbcSchema;
import io.tokido.identity.jdbc.JdbcUserStore;
import io.tokido.identity.jdbc.KeyRotation;
import io.tokido.identity.key.EncryptionKeyStore;
import io.tokido.identity.key.KeyStore;
import io.tokido.identity.user.UserStore;
import org.apiguardian.api.API;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnSingleCandidate;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.sql.DataSource;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Collections;
import java.util.List;

/**
 * Stores in the application's database, if {@code tokido-identity-jdbc} is on the classpath and there is a
 * {@link DataSource}. Any store defined by the application wins.
 */
@AutoConfiguration(before = TokidoIdentityAutoConfiguration.class, afterName = {
        "org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration", // Spring Boot 4
        "org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration"}) // Spring Boot 3
@ConditionalOnClass(JdbcGrantStore.class)
@ConditionalOnSingleCandidate(DataSource.class)
@EnableConfigurationProperties(TokidoIdentityProperties.class)
@API(status = API.Status.INTERNAL, since = "0.9.0")
public class TokidoIdentityJdbcAutoConfiguration {

    /** The data source once the tables exist, if we are to create them. */
    record Database(DataSource dataSource) {
    }

    @Bean
    Database tokidoDatabase(DataSource dataSource, TokidoIdentityProperties props) {
        if (props.getJdbc().isCreateSchema()) {
            JdbcSchema.create(dataSource);
        }
        return new Database(dataSource);
    }

    @Bean
    @ConditionalOnMissingBean(ClientStore.class)
    JdbcClientStore tokidoJdbcClientStore(Database db) {
        return new JdbcClientStore(db.dataSource());
    }

    @Bean
    @ConditionalOnMissingBean(UserStore.class)
    @ConditionalOnProperty(prefix = "tokido.identity.jdbc", name = "users", matchIfMissing = true)
    JdbcUserStore tokidoJdbcUserStore(Database db) {
        return new JdbcUserStore(db.dataSource());
    }

    @Bean
    @ConditionalOnMissingBean(GrantStore.class)
    JdbcGrantStore tokidoJdbcGrantStore(Database db, TokidoIdentityProperties props) {
        return new JdbcGrantStore(db.dataSource(), Clock.systemUTC(),
                Collections.max(List.of(Duration.ofDays(1), props.getAccessTokenTtl())));
    }

    @Bean
    @ConditionalOnMissingBean(ConsentStore.class)
    JdbcConsentStore tokidoJdbcConsentStore(Database db) {
        return new JdbcConsentStore(db.dataSource());
    }

    @Bean
    @ConditionalOnMissingBean(KeyStore.class)
    JdbcKeyStore tokidoJdbcKeyStore(Database db, TokidoIdentityProperties props) {
        return new JdbcKeyStore(db.dataSource(), masterKey(props), Clock.systemUTC(), rotation(props));
    }

    @Bean
    @ConditionalOnBean(UserStore.class)
    @ConditionalOnMissingBean(EncryptionKeyStore.class)
    JdbcEncryptionKeyStore tokidoJdbcEncryptionKeyStore(Database db, TokidoIdentityProperties props) {
        return new JdbcEncryptionKeyStore(db.dataSource(), masterKey(props), Clock.systemUTC(), rotation(props));
    }

    /** Replaced keys stay valid for as long as anything made with them. */
    private static KeyRotation rotation(TokidoIdentityProperties props) {
        return new KeyRotation(props.getJdbc().getRotateKeysAfter(), KeyRotation.DEFAULT.publishLead(),
                Collections.max(List.of(KeyRotation.DEFAULT.retain(), props.getAccessTokenTtl(),
                        props.getIdTokenTtl(), props.getSessionTtl())));
    }

    private static SecretKey masterKey(TokidoIdentityProperties props) {
        String configured = props.getJdbc().getMasterKey();
        byte[] key = null;
        try {
            key = configured == null ? null : Base64.getDecoder().decode(configured.trim());
        } catch (IllegalArgumentException e) {
            // reported below, without the value
        }
        if (key == null || key.length != 32) {
            throw new IllegalStateException("tokido.identity.jdbc.master-key must be 32 bytes in Base64. It encrypts "
                    + "the keys in the database; create one with: openssl rand -base64 32");
        }
        return new SecretKeySpec(key, "AES");
    }
}
