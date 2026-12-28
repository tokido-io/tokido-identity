package io.tokido.identity.http;

import org.apiguardian.api.API;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * A minimal, buffered, immutable request. Header lookup via {@link #header(String)} is case-insensitive.
 *
 * @param method              HTTP method; non-null
 * @param path                request path with no trailing slash (except root "/"); non-null
 * @param headers             request headers; non-null, immutable
 * @param formParams          parameters of an {@code application/x-www-form-urlencoded} body; non-null, immutable
 * @param queryParams         query-string parameters; non-null, immutable
 * @param cookies             cookies by name; non-null, immutable
 * @param duplicateParameters names sent more than once in the query string or in the body. OAuth forbids this, and
 *                            the maps can hold only one value, so adapters must report it here; non-null, immutable
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.1.0")
public record HttpRequest(String method, String path, Map<String, String> headers, Map<String, String> formParams,
                          Map<String, String> queryParams, Map<String, String> cookies,
                          Set<String> duplicateParameters) {

    public HttpRequest {
        Objects.requireNonNull(method, "method");
        Objects.requireNonNull(path, "path");
        if (path.length() > 1 && path.endsWith("/")) {
            path = path.substring(0, path.length() - 1);
        }
        headers = Map.copyOf(Objects.requireNonNull(headers, "headers"));
        formParams = Map.copyOf(Objects.requireNonNull(formParams, "formParams"));
        queryParams = Map.copyOf(Objects.requireNonNull(queryParams, "queryParams"));
        cookies = Map.copyOf(Objects.requireNonNull(cookies, "cookies"));
        duplicateParameters = Set.copyOf(Objects.requireNonNull(duplicateParameters, "duplicateParameters"));
    }

    /** A request without query parameters or cookies. */
    public HttpRequest(String method, String path, Map<String, String> headers, Map<String, String> formParams) {
        this(method, path, headers, formParams, Map.of(), Map.of(), Set.of());
    }

    /** A request with no headers or parameters (e.g. a GET). */
    public HttpRequest(String method, String path) {
        this(method, path, Map.of(), Map.of());
    }

    /** Case-insensitive header lookup (HTTP header names are case-insensitive). */
    public Optional<String> header(String name) {
        Objects.requireNonNull(name, "name");
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (e.getKey().equalsIgnoreCase(name)) {
                return Optional.ofNullable(e.getValue());
            }
        }
        return Optional.empty();
    }

    /** A single form parameter value, or null if absent. */
    public String formParam(String name) {
        return formParams.get(Objects.requireNonNull(name, "name"));
    }

    /** Prints names only: header, parameter and cookie values may be credentials. */
    @Override
    public String toString() {
        return method + " " + path + " query=" + queryParams.keySet() + " form=" + formParams.keySet();
    }
}
