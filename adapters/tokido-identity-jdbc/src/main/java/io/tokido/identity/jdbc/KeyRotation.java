package io.tokido.identity.jdbc;

import org.apiguardian.api.API;

import java.time.Duration;

/**
 * When keys are replaced.
 *
 * @param rotateAfter age at which a new key is created
 * @param publishLead how long a new key is published before it is used, so that clients and other instances know it
 * @param retain      how long a replaced key is still accepted; at least the lifetime of tokens and login sessions
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.8.0")
public record KeyRotation(Duration rotateAfter, Duration publishLead, Duration retain) {

    /** New key every 90 days, published an hour ahead, accepted for a day after. */
    public static final KeyRotation DEFAULT =
            new KeyRotation(Duration.ofDays(90), Duration.ofHours(1), Duration.ofDays(1));

    public KeyRotation {
        if (publishLead.compareTo(KeyTable.REFRESH) <= 0) {
            throw new IllegalArgumentException("publishLead must be longer than a minute");
        }
        if (rotateAfter.compareTo(publishLead) <= 0) {
            throw new IllegalArgumentException("rotateAfter must be longer than publishLead");
        }
        if (retain.isNegative()) {
            throw new IllegalArgumentException("retain must not be negative");
        }
    }
}
