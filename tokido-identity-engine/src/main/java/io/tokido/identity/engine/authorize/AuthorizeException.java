package io.tokido.identity.engine.authorize;

import io.tokido.identity.grant.OAuthError;

/** An invalid authorization request. Reported to the client by redirect if {@code redirectUri} is set, else on a page. */
final class AuthorizeException extends RuntimeException {

    final transient OAuthError error;
    final String redirectUri;
    final String state;

    AuthorizeException(OAuthError error, String description, String redirectUri, String state) {
        super(description, null, false, false);
        this.error = error;
        this.redirectUri = redirectUri;
        this.state = state;
    }
}
