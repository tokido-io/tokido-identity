package io.tokido.identity.spring;

import io.tokido.identity.http.HttpRequest;
import io.tokido.identity.http.HttpResponse;
import io.tokido.identity.http.Router;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Binds the framework-neutral {@link Router} to Spring MVC. Thin shim, no logic; methods are checked by the router. */
@RestController
public class TokidoIdentityController {

    private final Router router;

    public TokidoIdentityController(Router router) {
        this.router = router;
    }

    @RequestMapping({"/.well-known/openid-configuration", "/jwks", "/token", "/authorize", "/login",
            "/login/callback", "/userinfo"})
    public ResponseEntity<String> handle(HttpServletRequest request) {
        HttpResponse response = router.route(toRequest(request));
        HttpHeaders headers = new HttpHeaders();
        response.headers().forEach(headers::set);
        response.setCookies().forEach(cookie -> headers.add(HttpHeaders.SET_COOKIE, cookie));
        return ResponseEntity.status(response.status().code()).headers(headers).body(response.body());
    }

    private static HttpRequest toRequest(HttpServletRequest request) {
        Map<String, String> headers = new LinkedHashMap<>();
        Collections.list(request.getHeaderNames()).forEach(name -> headers.put(name, request.getHeader(name)));
        Map<String, String> cookies = new LinkedHashMap<>();
        if (request.getCookies() != null) {
            for (Cookie cookie : request.getCookies()) {
                cookies.putIfAbsent(cookie.getName(), cookie.getValue());
            }
        }

        // The servlet parameter map puts query values before body values. They are kept apart because credentials
        // in a URL must not be honoured (RFC 6749 §2.3.1).
        Map<String, List<String>> query = parseQuery(request.getQueryString());
        Map<String, List<String>> form = new LinkedHashMap<>();
        request.getParameterMap().forEach((name, values) -> {
            int fromQuery = query.getOrDefault(name, List.of()).size();
            if (values.length > fromQuery) {
                form.put(name, List.of(values).subList(fromQuery, values.length));
            }
        });
        Set<String> duplicates = new HashSet<>();
        String path = request.getRequestURI().substring(request.getContextPath().length());
        return new HttpRequest(request.getMethod(), path, headers, single(form, duplicates),
                single(query, duplicates), cookies, duplicates);
    }

    private static Map<String, String> single(Map<String, List<String>> params, Set<String> duplicates) {
        Map<String, String> out = new LinkedHashMap<>();
        params.forEach((name, values) -> {
            out.put(name, values.get(0));
            if (values.size() > 1) {
                duplicates.add(name);
            }
        });
        return out;
    }

    private static Map<String, List<String>> parseQuery(String query) {
        Map<String, List<String>> params = new LinkedHashMap<>();
        if (query != null) {
            for (String pair : query.split("&")) {
                if (!pair.isEmpty()) {
                    int eq = pair.indexOf('=');
                    params.computeIfAbsent(decode(eq < 0 ? pair : pair.substring(0, eq)), k -> new ArrayList<>())
                            .add(eq < 0 ? "" : decode(pair.substring(eq + 1)));
                }
            }
        }
        return params;
    }

    private static String decode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return value; // malformed escape: keep it literal rather than failing the request
        }
    }
}
