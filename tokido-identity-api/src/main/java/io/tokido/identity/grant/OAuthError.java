package io.tokido.identity.grant;

import org.apiguardian.api.API;

import java.util.Locale;

/**
 * OAuth 2.0 / OpenID Connect error codes: token endpoint (RFC 6749 §5.2) and authorization
 * endpoint (RFC 6749 §4.1.2.1, OpenID Connect Core §3.1.2.6). {@link #code()} is the
 * wire value emitted in the {@code error} field of an error response.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.2.0")
public enum OAuthError {

    /** The request is missing a parameter or is otherwise malformed. */
    INVALID_REQUEST,

    /** Client authentication failed (unknown client, bad secret, or disallowed method). */
    INVALID_CLIENT,

    /** The supplied grant (e.g. code, refresh token) is invalid. */
    INVALID_GRANT,

    /** The authenticated client is not permitted to use this grant type. */
    UNAUTHORIZED_CLIENT,

    /** The grant type is not supported by the authorization server. */
    UNSUPPORTED_GRANT_TYPE,

    /** The requested scope exceeds what the client is allowed. */
    INVALID_SCOPE,

    /** An unexpected server-side condition prevented fulfilling the request. */
    SERVER_ERROR,

    /** The user or the server denied the request. */
    ACCESS_DENIED,

    /** The {@code response_type} is not supported. */
    UNSUPPORTED_RESPONSE_TYPE,

    /** {@code prompt=none} was requested but the user must log in. */
    LOGIN_REQUIRED,

    /** {@code prompt=none} was requested but the user must give consent. */
    CONSENT_REQUIRED,

    /** The login did not reach an authentication context class the client requires. */
    UNMET_AUTHENTICATION_REQUIREMENTS,

    /** The {@code request} parameter is not supported. */
    REQUEST_NOT_SUPPORTED,

    /** The {@code request_uri} parameter is not supported. */
    REQUEST_URI_NOT_SUPPORTED,

    /** The {@code registration} parameter is not supported. */
    REGISTRATION_NOT_SUPPORTED,

    /** The access token is invalid, expired or revoked (RFC 6750). */
    INVALID_TOKEN,

    /** The access token lacks a scope the resource needs (RFC 6750). */
    INSUFFICIENT_SCOPE;

    /** The RFC 6749 wire value, e.g. {@code "invalid_client"}. */
    public String code() {
        return name().toLowerCase(Locale.ROOT);
    }
}
