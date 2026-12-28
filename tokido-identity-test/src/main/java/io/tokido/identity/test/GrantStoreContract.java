package io.tokido.identity.test;

import io.tokido.identity.authn.Authentication;
import io.tokido.identity.claims.ClaimsRequest;
import io.tokido.identity.grant.AuthorizationCode;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.grant.Redemption;
import io.tokido.identity.grant.RefreshToken;
import org.apiguardian.api.API;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;

/** Contract any {@link GrantStore} must satisfy, including atomic redemption under contention. */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public abstract class GrantStoreContract {

    private static final Instant NOW = Instant.parse("2026-06-26T00:00:00Z");

    private GrantStore store;

    protected abstract GrantStore createGrantStore();

    @BeforeEach
    void setUp() {
        store = createGrantStore();
    }

    private static AuthorizationCode code(String hash) {
        return new AuthorizationCode(hash, "grant-" + hash, "c1", "https://app.example.com/cb",
                Set.of("openid", "email"), "nonce", "challenge",
                new Authentication("user-1", NOW.minusSeconds(5), "acr-1", Set.of("pwd", "otp")),
                NOW, NOW.plusSeconds(60), new ClaimsRequest(Set.of("email", "name"), Set.of("address")));
    }

    @Test
    protected void code_round_trips_with_every_field() {
        store.saveCode(code("h1"));
        assertThat(store.redeemCode("h1")).isEqualTo(new Redemption.Redeemed<>(code("h1")));
    }

    @Test
    protected void code_with_only_required_fields_round_trips() {
        AuthorizationCode minimal = new AuthorizationCode("h2", "g2", "c1", "app:/cb", Set.of("read"), null, null,
                new Authentication("user-1", NOW, null, Set.of()), NOW, NOW.plusSeconds(60));
        store.saveCode(minimal);
        assertThat(store.redeemCode("h2")).isEqualTo(new Redemption.Redeemed<>(minimal));
    }

    @Test
    protected void second_redemption_is_a_replay_that_still_identifies_the_grant() {
        store.saveCode(code("h3"));
        store.redeemCode("h3");
        assertThat(store.redeemCode("h3")).isEqualTo(new Redemption.Replayed<>(code("h3")));
    }

    @Test
    protected void unknown_code_is_unknown() {
        assertThat(store.redeemCode("nope")).isEqualTo(new Redemption.Unknown<>());
    }

    @Test
    protected void concurrent_redemption_has_exactly_one_winner() throws Exception {
        store.saveCode(code("h4"));
        assertThat(winners(() -> store.redeemCode("h4"))).isEqualTo(1);
    }

    private static RefreshToken refreshToken(String hash) {
        return new RefreshToken(hash, "grant-" + hash, "c1", Set.of("openid", "offline_access"),
                new Authentication("user-1", NOW.minusSeconds(5), "acr-1", Set.of("pwd")), NOW, NOW.plusSeconds(86400),
                new ClaimsRequest(Set.of(), Set.of("email")));
    }

    @Test
    protected void refresh_token_round_trips_once() {
        store.saveRefreshToken(refreshToken("r1"));
        assertThat(store.redeemRefreshToken("r1")).isEqualTo(new Redemption.Redeemed<>(refreshToken("r1")));
        assertThat(store.redeemRefreshToken("r1")).isEqualTo(new Redemption.Replayed<>(refreshToken("r1")));
    }

    @Test
    protected void finding_a_refresh_token_does_not_use_it() {
        assertThat(store.findRefreshToken("r4")).isEmpty();
        store.saveRefreshToken(refreshToken("r4"));
        assertThat(store.findRefreshToken("r4")).contains(refreshToken("r4"));
        assertThat(store.redeemRefreshToken("r4")).isInstanceOf(Redemption.Redeemed.class);
        assertThat(store.findRefreshToken("r4")).contains(refreshToken("r4"));
    }

    @Test
    protected void access_tokens_are_revoked_one_by_one() {
        assertThat(store.isAccessTokenRevoked("jti-1")).isFalse();
        store.revokeAccessToken("jti-1", NOW.plusSeconds(3600));
        store.revokeAccessToken("jti-1", NOW.plusSeconds(3600));
        assertThat(store.isAccessTokenRevoked("jti-1")).isTrue();
        assertThat(store.isAccessTokenRevoked("jti-2")).isFalse();
        assertThat(store.isGrantRevoked("jti-1")).isFalse();
    }

    @Test
    protected void codes_and_refresh_tokens_are_separate() {
        store.saveRefreshToken(refreshToken("r2"));
        assertThat(store.redeemCode("r2")).isEqualTo(new Redemption.Unknown<>());
        store.saveCode(code("h5"));
        assertThat(store.redeemRefreshToken("h5")).isEqualTo(new Redemption.Unknown<>());
    }

    @Test
    protected void concurrent_refresh_has_exactly_one_winner() throws Exception {
        store.saveRefreshToken(refreshToken("r3"));
        assertThat(winners(() -> store.redeemRefreshToken("r3"))).isEqualTo(1);
    }

    @Test
    protected void revocation_is_per_grant_idempotent_and_accepts_unknown_ids() {
        assertThat(store.isGrantRevoked("g1")).isFalse();
        store.revokeGrant("g1", NOW);
        store.revokeGrant("g1", NOW.plusSeconds(1));
        assertThat(store.isGrantRevoked("g1")).isTrue();
        assertThat(store.isGrantRevoked("g2")).isFalse();
    }

    /** Run {@code redeem} from many threads at once and count first uses. */
    protected static <T> long winners(Callable<Redemption<T>> redeem) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            long winners = 0;
            for (Future<Redemption<T>> f : pool.invokeAll(List.of(redeem, redeem, redeem, redeem,
                    redeem, redeem, redeem, redeem))) {
                if (f.get() instanceof Redemption.Redeemed<T>) {
                    winners++;
                }
            }
            return winners;
        } finally {
            pool.shutdownNow();
        }
    }
}
