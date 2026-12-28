package io.tokido.identity.spring;

import io.tokido.identity.authn.AuthnStep;

import java.util.List;

/** Login steps made from {@code tokido.identity.federation.*}; one bean because their number is only known at runtime. */
record FederatedLogins(List<AuthnStep> steps) {
}
