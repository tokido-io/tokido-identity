package io.tokido.identity.engine.management;

import io.tokido.identity.engine.grant.TokenResult;
import org.apiguardian.api.API;

import java.util.Map;
import java.util.Objects;

/** Outcome of an introspection or revocation request. */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public sealed interface ManagementResult {

    /** @param body response members; empty for revocation */
    record Success(Map<String, Object> body) implements ManagementResult {
        public Success {
            Objects.requireNonNull(body, "body");
        }
    }

    record Failure(TokenResult.Error error) implements ManagementResult {
        public Failure {
            Objects.requireNonNull(error, "error");
        }
    }
}
