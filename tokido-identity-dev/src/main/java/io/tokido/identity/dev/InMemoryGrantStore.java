package io.tokido.identity.dev;

import io.tokido.identity.grant.AuthorizationCode;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.grant.Redemption;
import io.tokido.identity.grant.RefreshToken;
import org.apiguardian.api.API;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/** DEV-ONLY in-memory {@link GrantStore}. Nothing is ever purged, and instances do not share state. */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public final class InMemoryGrantStore implements GrantStore {

    private record Entry<T>(T value, AtomicBoolean used) {
        Redemption<T> redeem() {
            return used.compareAndSet(false, true) ? new Redemption.Redeemed<>(value) : new Redemption.Replayed<>(value);
        }
    }

    private final Map<String, Entry<AuthorizationCode>> codes = new ConcurrentHashMap<>();
    private final Map<String, Entry<RefreshToken>> refreshTokens = new ConcurrentHashMap<>();
    private final Map<String, Instant> revokedAccessTokens = new ConcurrentHashMap<>();
    private final Map<String, Instant> revokedGrants = new ConcurrentHashMap<>();

    @Override
    public void saveCode(AuthorizationCode code) {
        codes.put(code.codeHash(), new Entry<>(code, new AtomicBoolean()));
    }

    @Override
    public Redemption<AuthorizationCode> redeemCode(String codeHash) {
        Entry<AuthorizationCode> entry = codes.get(codeHash);
        return entry == null ? new Redemption.Unknown<>() : entry.redeem();
    }

    @Override
    public void saveRefreshToken(RefreshToken token) {
        refreshTokens.put(token.tokenHash(), new Entry<>(token, new AtomicBoolean()));
    }

    @Override
    public Redemption<RefreshToken> redeemRefreshToken(String tokenHash) {
        Entry<RefreshToken> entry = refreshTokens.get(tokenHash);
        return entry == null ? new Redemption.Unknown<>() : entry.redeem();
    }

    @Override
    public Optional<RefreshToken> findRefreshToken(String tokenHash) {
        return Optional.ofNullable(refreshTokens.get(tokenHash)).map(Entry::value);
    }

    @Override
    public void revokeAccessToken(String jti, Instant expiresAt) {
        revokedAccessTokens.put(jti, expiresAt);
    }

    @Override
    public boolean isAccessTokenRevoked(String jti) {
        return revokedAccessTokens.containsKey(jti);
    }

    @Override
    public void revokeGrant(String grantId, Instant revokedAt) {
        revokedGrants.putIfAbsent(grantId, revokedAt);
    }

    @Override
    public boolean isGrantRevoked(String grantId) {
        return revokedGrants.containsKey(grantId);
    }
}
