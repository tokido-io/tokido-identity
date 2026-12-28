package io.tokido.identity.grant;

import org.apiguardian.api.API;

import java.time.Instant;
import java.util.Optional;

/**
 * Storage SPI for issued grants. All instances of the provider must share it.
 *
 * <p>Redemption must be <strong>atomic</strong>: when several callers redeem the same hash at once, exactly one
 * gets {@link Redemption.Redeemed}. In SQL, use a conditional update and check the row count.
 *
 * <p>Redeemed codes and refresh tokens and revocations must stay readable for as long as tokens derived from them can be
 * valid. The engine checks expiry itself, so a store may return expired entries.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public interface GrantStore {

    /** Store a new authorization code. */
    void saveCode(AuthorizationCode code);

    /**
     * Atomically mark a code as used.
     *
     * @param codeHash base64url SHA-256 of the presented code; non-null
     * @return the outcome; never null
     */
    Redemption<AuthorizationCode> redeemCode(String codeHash);

    /** Store a new refresh token. */
    void saveRefreshToken(RefreshToken token);

    /**
     * Atomically mark a refresh token as used.
     *
     * @param tokenHash base64url SHA-256 of the presented token; non-null
     * @return the outcome; never null
     */
    Redemption<RefreshToken> redeemRefreshToken(String tokenHash);

    /** Look up a refresh token, used or not, without using it. */
    Optional<RefreshToken> findRefreshToken(String tokenHash);

    /**
     * Revoke a single access token. Idempotent.
     *
     * @param jti       the token's {@code jti} claim; non-null
     * @param expiresAt when the token expires anyway; the entry can be deleted then
     */
    void revokeAccessToken(String jti, Instant expiresAt);

    /** Whether {@link #revokeAccessToken} was called for this id. */
    boolean isAccessTokenRevoked(String jti);

    /**
     * Revoke a user authorization, and with it every token that carries its id. Idempotent; must also work
     * for an id the store has not seen.
     */
    void revokeGrant(String grantId, Instant revokedAt);

    /** Whether {@link #revokeGrant} was called for this id. */
    boolean isGrantRevoked(String grantId);
}
