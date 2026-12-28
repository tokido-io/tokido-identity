package io.tokido.identity.grant;

import org.apiguardian.api.API;

import java.util.Objects;

/** The outcome of an atomic attempt to redeem a single-use credential. */
@API(status = API.Status.EXPERIMENTAL, since = "0.3.0")
public sealed interface Redemption<T> {

    /** First use: the caller owns {@code value}. */
    record Redeemed<T>(T value) implements Redemption<T> {
        public Redeemed {
            Objects.requireNonNull(value, "value");
        }
    }

    /** Already used before: a sign of theft. */
    record Replayed<T>(T value) implements Redemption<T> {
        public Replayed {
            Objects.requireNonNull(value, "value");
        }
    }

    /** No such credential. */
    record Unknown<T>() implements Redemption<T> {
    }
}
