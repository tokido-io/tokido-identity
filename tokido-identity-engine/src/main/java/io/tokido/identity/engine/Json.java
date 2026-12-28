package io.tokido.identity.engine;

import com.nimbusds.jose.util.JSONObjectUtils;
import io.tokido.identity.protocol.JsonWebKey;
import io.tokido.identity.protocol.JsonWebKeySet;
import org.apiguardian.api.API;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** JSON serialization for engine outputs, via Nimbus's bundled JSON writer. */
@API(status = API.Status.INTERNAL, since = "0.1.0")
public final class Json {

    private Json() {
    }

    /**
     * Parse a JSON object.
     *
     * @throws IllegalArgumentException if {@code json} is not a JSON object
     */
    public static Map<String, Object> parse(String json) {
        if (!json.stripLeading().startsWith("{")) {
            throw new IllegalArgumentException("not a JSON object"); // the parser reads [] as an empty object
        }
        try {
            return JSONObjectUtils.parse(json);
        } catch (java.text.ParseException e) {
            throw new IllegalArgumentException("not a JSON object", e);
        }
    }

    /** Serialize an ordered map to a JSON object string. */
    public static String write(Map<String, Object> map) {
        return JSONObjectUtils.toJSONString(map);
    }

    /** Serialize a JWK Set to {@code {"keys":[...]}}. */
    public static String write(JsonWebKeySet set) {
        List<Object> keys = set.keys().stream().map(JsonWebKey::members).map(m -> (Object) m).toList();
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("keys", keys);
        return JSONObjectUtils.toJSONString(root);
    }
}
