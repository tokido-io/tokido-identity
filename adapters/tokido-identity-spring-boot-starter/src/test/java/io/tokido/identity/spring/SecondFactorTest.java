package io.tokido.identity.spring;

import io.tokido.identity.authn.AuthnContext;
import io.tokido.identity.authn.AuthnResult;
import io.tokido.identity.authn.AuthnStep;
import io.tokido.identity.engine.IdentityEngine;
import io.tokido.identity.engine.authn.PasswordAuthnStep;
import io.tokido.identity.dev.InMemoryUserStore;
import io.tokido.identity.user.PasswordHasher;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;

import static org.assertj.core.api.Assertions.assertThat;

/** The order the login guide promises. */
class SecondFactorTest {

    @Configuration
    static class App {
        @Bean
        InMemoryUserStore users(PasswordHasher hasher) {
            return new InMemoryUserStore(hasher);
        }

        @Bean
        @Order(10)
        AuthnStep otp() {
            return new AuthnStep() {
                @Override public String id() {
                    return "otp";
                }

                @Override public AuthnResult authenticate(AuthnContext context) {
                    return new AuthnResult.Skip();
                }
            };
        }
    }

    @Test
    void password_step_comes_before_an_ordered_second_factor() {
        new WebApplicationContextRunner().withConfiguration(AutoConfigurations.of(TokidoIdentityAutoConfiguration.class))
                .withUserConfiguration(App.class)
                .withPropertyValues("tokido.identity.issuer=https://idp.example.com", "tokido.identity.dev-keys=true")
                .run(context -> {
                    assertThat(context).hasSingleBean(IdentityEngine.class);
                    assertThat(context.getBeanProvider(AuthnStep.class).orderedStream().toList())
                            .first().isInstanceOf(PasswordAuthnStep.class);
                });
    }
}
