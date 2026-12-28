package io.tokido.identity.federation;

/** The other provider's response cannot be used. The message is for our log, not for the user. */
final class FederationException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    FederationException(String message) {
        super(message);
    }

    FederationException(String message, Throwable cause) {
        super(message, cause);
    }
}
