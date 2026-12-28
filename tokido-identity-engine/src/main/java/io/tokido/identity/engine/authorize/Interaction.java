package io.tokido.identity.engine.authorize;

import io.tokido.identity.authn.Authentication;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * An authorization request waiting for the user, as carried in the interaction cookie. Holds the raw request
 * parameters, which are validated again on every step.
 *
 * @param csrf           token a form submission must repeat
 * @param expiresAt      when the login must be finished
 * @param params         original request parameters
 * @param completed      ids of steps that have succeeded
 * @param stepState      state per step id
 * @param pendingStep    step waiting for an external callback, or null
 * @param authentication result so far, or null
 * @param authenticatedAt when {@code authentication} was last confirmed here, or null
 */
record Interaction(String csrf, Instant expiresAt, Map<String, String> params, Set<String> completed,
                   Map<String, Map<String, String>> stepState, String pendingStep, Authentication authentication,
                   Instant authenticatedAt) {

    static final String PURPOSE = "tokido-interaction";

    Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("csrf", csrf);
        m.put("exp", expiresAt.getEpochSecond());
        m.put("req", params);
        m.put("done", List.copyOf(completed));
        m.put("steps", stepState);
        if (pendingStep != null) {
            m.put("wait", pendingStep);
        }
        if (authentication != null) {
            m.put("auth", authToMap(authentication));
            putLoginAt(m, authenticatedAt);
        }
        return m;
    }

    @SuppressWarnings("unchecked")
    static Interaction fromMap(Map<String, Object> m) {
        Map<String, Map<String, String>> steps = new HashMap<>();
        ((Map<String, Object>) m.get("steps")).forEach((k, v) -> steps.put(k, (Map<String, String>) v));
        Object auth = m.get("auth");
        return new Interaction((String) m.get("csrf"), epoch(m.get("exp")), (Map<String, String>) m.get("req"),
                new LinkedHashSet<>((List<String>) m.get("done")), steps, (String) m.get("wait"),
                auth == null ? null : authFromMap((Map<String, Object>) auth),
                auth == null ? null : loginAt(m));
    }

    static Map<String, Object> authToMap(Authentication a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sub", a.subject());
        m.put("time", a.authTime().getEpochSecond());
        if (a.acr() != null) {
            m.put("acr", a.acr());
        }
        m.put("amr", new ArrayList<>(a.amr()));
        return m;
    }

    @SuppressWarnings("unchecked")
    static Authentication authFromMap(Map<String, Object> m) {
        return new Authentication((String) m.get("sub"), epoch(m.get("time")), (String) m.get("acr"),
                new LinkedHashSet<>((List<String>) m.get("amr")));
    }

    /** The milliseconds are apart, so that versions before 0.11 can read the seconds. */
    static void putLoginAt(Map<String, Object> m, Instant at) {
        m.put("at", at.getEpochSecond());
        m.put("ms", at.getNano() / 1_000_000);
    }

    static Instant loginAt(Map<String, Object> m) {
        Instant at = epoch(m.get("at"));
        return m.get("ms") instanceof Number ms ? at.plusMillis(ms.longValue()) : at;
    }

    static Instant epoch(Object value) {
        return Instant.ofEpochSecond(((Number) value).longValue());
    }
}
