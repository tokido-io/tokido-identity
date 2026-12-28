package io.tokido.identity.spring;

import io.tokido.identity.client.ClientStore;
import io.tokido.identity.engine.IdentityEngine;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.jdbc.JdbcClientStore;
import io.tokido.identity.jdbc.JdbcGrantStore;
import io.tokido.identity.jdbc.JdbcUserStore;
import io.tokido.identity.user.UserStore;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;

import javax.sql.DataSource;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class JdbcAutoConfigurationTest {

    private static final String KEY = "tokido.identity.jdbc.master-key=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(TokidoIdentityJdbcAutoConfiguration.class,
                    TokidoIdentityAutoConfiguration.class))
            .withBean(DataSource.class, () -> {
                JdbcDataSource db = new JdbcDataSource();
                db.setURL("jdbc:h2:mem:auto;DB_CLOSE_DELAY=-1");
                return db;
            })
            .withPropertyValues("tokido.identity.issuer=http://localhost", "tokido.identity.jdbc.create-schema=true");

    @Test
    void uses_the_database_for_everything_and_keeps_keys_across_restarts() {
        String[] jwks = new String[1];
        runner.withPropertyValues(KEY).run(context -> {
            assertThat(context).hasSingleBean(JdbcUserStore.class).hasSingleBean(JdbcClientStore.class);
            assertThat(context.getBean(GrantStore.class)).isInstanceOf(JdbcGrantStore.class);
            IdentityEngine engine = context.getBean(IdentityEngine.class);
            assertThat(engine.authorization()).isPresent();
            jwks[0] = engine.jwksJson();
        });
        runner.withPropertyValues(KEY).run(context ->
                assertThat(context.getBean(IdentityEngine.class).jwksJson()).isEqualTo(jwks[0]));
    }

    @Test
    void application_beans_win() {
        ClientStore own = id -> Optional.empty();
        runner.withPropertyValues(KEY).withBean(ClientStore.class, () -> own).run(context -> {
            assertThat(context).hasSingleBean(ClientStore.class);
            assertThat(context.getBean(ClientStore.class)).isSameAs(own);
        });
    }

    @Test
    void user_login_can_be_left_out() {
        runner.withPropertyValues(KEY, "tokido.identity.jdbc.users=false").run(context -> {
            assertThat(context).hasNotFailed().doesNotHaveBean(UserStore.class);
            IdentityEngine engine = context.getBean(IdentityEngine.class);
            assertThat(engine.authorization()).isEmpty();
            assertThat(engine.tokenManagement().orElseThrow().supportsRevocation()).isTrue();
        });
    }

    @Test
    void bad_master_key_is_explained_but_not_printed() {
        for (String key : new String[] {"c2hvcnQ=", "not base64!"}) {
            runner.withPropertyValues("tokido.identity.jdbc.master-key=" + key).run(context ->
                    assertThat(context.getStartupFailure()).rootCause().hasMessageContaining("openssl rand -base64 32")
                            .hasMessageNotContaining(key));
        }
    }
}
