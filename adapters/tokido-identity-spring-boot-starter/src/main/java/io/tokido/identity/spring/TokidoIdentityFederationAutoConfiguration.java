package io.tokido.identity.spring;

import io.tokido.identity.authn.AuthnStep;
import io.tokido.identity.dev.InMemoryUserStore;
import io.tokido.identity.federation.FederatedAccounts;
import io.tokido.identity.federation.JustInTimeUsers;
import io.tokido.identity.federation.OidcFederationStep;
import io.tokido.identity.federation.UpstreamProvider;
import io.tokido.identity.jdbc.JdbcUserStore;
import io.tokido.identity.user.UserStore;
import org.apiguardian.api.API;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/** Login through other providers, configured with {@code tokido.identity.federation.*}. */
@AutoConfiguration(after = TokidoIdentityJdbcAutoConfiguration.class, before = TokidoIdentityAutoConfiguration.class)
@ConditionalOnClass(OidcFederationStep.class)
@EnableConfigurationProperties(TokidoIdentityProperties.class)
@API(status = API.Status.INTERNAL, since = "0.9.0")
public class TokidoIdentityFederationAutoConfiguration {

    /** New users are created on first login where we know how to save them. */
    @ConditionalOnClass(JdbcUserStore.class)
    static class JdbcAccounts {
        @Bean
        @ConditionalOnBean(JdbcUserStore.class)
        @ConditionalOnMissingBean
        FederatedAccounts tokidoFederatedAccounts(JdbcUserStore users) {
            return new JustInTimeUsers(users, users::save, users::updateClaims);
        }
    }

    @ConditionalOnClass(InMemoryUserStore.class)
    static class InMemoryAccounts {
        @Bean
        @ConditionalOnBean(InMemoryUserStore.class)
        @ConditionalOnMissingBean
        FederatedAccounts tokidoInMemoryFederatedAccounts(InMemoryUserStore users) {
            return new JustInTimeUsers(users, users::save, users::updateClaims);
        }
    }

    @Bean
    FederatedLogins tokidoFederatedLogins(TokidoIdentityProperties props, ObjectProvider<FederatedAccounts> accounts,
                                          ObjectProvider<UserStore> users) {
        List<AuthnStep> steps = new ArrayList<>();
        props.getFederation().forEach((id, p) -> {
            FederatedAccounts found = accounts.getIfAvailable();
            if (found == null || users.getIfAvailable() == null) {
                throw new IllegalStateException("tokido.identity.federation needs a UserStore and a FederatedAccounts "
                        + "bean that finds or creates the local user, e.g. new JustInTimeUsers(users, users::save, users::updateClaims)");
            }
            if (p.getIssuer() == null || p.getClientId() == null) {
                throw new IllegalStateException("tokido.identity.federation." + id + " needs issuer and client-id");
            }
            steps.add(new OidcFederationStep(new UpstreamProvider(id,
                    p.getLabel() == null ? "Sign in with " + id : p.getLabel(), URI.create(p.getIssuer()),
                    p.getClientId(), p.getClientSecret(), Set.copyOf(p.getScopes())), found));
        });
        return new FederatedLogins(List.copyOf(steps));
    }
}
