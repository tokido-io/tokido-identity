package io.tokido.identity.http;

import org.apiguardian.api.API;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A buffered, immutable response.
 *
 * @param status     status; non-null
 * @param body       body string; non-null
 * @param headers    response headers; non-null, immutable
 * @param setCookies {@code Set-Cookie} header values, each to be sent as its own header; non-null, immutable
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.1.0")
public record HttpResponse(HttpStatus status, String body, Map<String, String> headers, List<String> setCookies) {
    public HttpResponse {
        Objects.requireNonNull(status, "status");
        Objects.requireNonNull(body, "body");
        headers = Map.copyOf(Objects.requireNonNull(headers, "headers"));
        setCookies = List.copyOf(Objects.requireNonNull(setCookies, "setCookies"));
    }

    /** A response that sets no cookies. */
    public HttpResponse(HttpStatus status, String body, Map<String, String> headers) {
        this(status, body, headers, List.of());
    }

    /** JSON response with Content-Type and Cache-Control set. */
    public static HttpResponse json(HttpStatus status, String body, String cacheControl) {
        Map<String, String> h = new LinkedHashMap<>();
        h.put("Content-Type", MediaType.APPLICATION_JSON);
        h.put("Cache-Control", cacheControl);
        return new HttpResponse(status, body, h);
    }

    /** Omits the body, the cookies and the header values, which can hold tokens and codes. */
    @Override
    public String toString() {
        return "HttpResponse[status=" + status + ", headers=" + headers.keySet() + "]";
    }
}
