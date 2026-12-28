package io.tokido.identity.test;

import io.tokido.identity.grant.AuthorizationCode;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.grant.Redemption;
import io.tokido.identity.grant.RefreshToken;

import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** Self-test: a trivial synchronized store must satisfy the {@link GrantStoreContract}. */
class GrantStoreContractSelfTest extends GrantStoreContract {

    @Override
    protected GrantStore createGrantStore() {
        Map<String, AuthorizationCode> codes = new HashMap<>();
        Map<String, RefreshToken> refreshTokens = new HashMap<>();
        Set<String> used = new HashSet<>();
        Set<String> revokedJtis = new HashSet<>();
        Set<String> revoked = new HashSet<>();
        return new GrantStore() {
            @Override public synchronized void saveCode(AuthorizationCode code) {
                codes.put(code.codeHash(), code);
            }

            @Override public synchronized Redemption<AuthorizationCode> redeemCode(String codeHash) {
                AuthorizationCode code = codes.get(codeHash);
                if (code == null) {
                    return new Redemption.Unknown<>();
                }
                return used.add(codeHash) ? new Redemption.Redeemed<>(code) : new Redemption.Replayed<>(code);
            }

            @Override public synchronized Optional<RefreshToken> findRefreshToken(String tokenHash) {
                return Optional.ofNullable(refreshTokens.get(tokenHash));
            }

            @Override public synchronized void revokeAccessToken(String jti, Instant expiresAt) {
                revokedJtis.add(jti);
            }

            @Override public synchronized boolean isAccessTokenRevoked(String jti) {
                return revokedJtis.contains(jti);
            }

            @Override public synchronized void saveRefreshToken(RefreshToken token) {
                refreshTokens.put(token.tokenHash(), token);
            }

            @Override public synchronized Redemption<RefreshToken> redeemRefreshToken(String tokenHash) {
                RefreshToken token = refreshTokens.get(tokenHash);
                if (token == null) {
                    return new Redemption.Unknown<>();
                }
                return used.add(tokenHash) ? new Redemption.Redeemed<>(token) : new Redemption.Replayed<>(token);
            }

            @Override public synchronized void revokeGrant(String grantId, Instant revokedAt) {
                revoked.add(grantId);
            }

            @Override public synchronized boolean isGrantRevoked(String grantId) {
                return revoked.contains(grantId);
            }
        };
    }
}
