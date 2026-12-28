package io.tokido.identity.federation;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.factories.DefaultJWSVerifierFactory;
import com.nimbusds.jose.jwk.AsymmetricJWK;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Collectors;

/** Talks to one provider and checks what it returns (OpenID Connect Core §3.1.3). Caches its metadata and keys. */
final class UpstreamClient {

    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final Duration METADATA_TTL = Duration.ofHours(12);
    /** After a failed attempt, logins fail at once for this long, or an unreachable provider would tie up all threads. */
    static final Duration RETRY_AFTER = Duration.ofSeconds(30);
    private static final Duration WAIT_FOR_OTHERS = Duration.ofSeconds(2);
    /** Limits how often tokens with an unknown key can make us fetch the key set again. */
    private static final Duration KEY_REFRESH = Duration.ofMinutes(1);
    static final Duration CLOCK_SKEW = Duration.ofMinutes(1);
    private static final int MAX_RESPONSE = 1 << 20;

    record Metadata(URI authorizationEndpoint, URI tokenEndpoint, URI jwksUri, URI userinfoEndpoint,
                    boolean basicAuth, boolean issParameter, Instant loadedAt) {
    }

    record Tokens(String idToken, String accessToken) {
    }

    private record Keys(JWKSet set, Instant loadedAt) {
    }

    private final UpstreamProvider provider;
    private final HttpClient http;
    private volatile Metadata metadata;
    private volatile Keys keys;
    private final ReentrantLock loading = new ReentrantLock();
    private volatile Instant retryAt = Instant.MIN;

    UpstreamClient(UpstreamProvider provider, HttpClient http) {
        this.provider = provider;
        this.http = http;
    }

    /** The provider's metadata. An old copy is used while a new one cannot be loaded. */
    Metadata metadata(Instant now) {
        Metadata known = metadata;
        if (known != null && now.isBefore(known.loadedAt().plus(METADATA_TTL))) {
            return known;
        }
        if (now.isBefore(retryAt) || !lock()) {
            return orUnavailable(known);
        }
        try {
            if (metadata != known) {
                return metadata; // another thread was faster
            }
            if (now.isBefore(retryAt)) {
                return orUnavailable(known);
            }
            metadata = load(now);
            return metadata;
        } catch (FederationException e) {
            retryAt = now.plus(RETRY_AFTER);
            if (known == null) {
                throw e;
            }
            return known;
        } finally {
            loading.unlock();
        }
    }

    private boolean lock() {
        try {
            return loading.tryLock(WAIT_FOR_OTHERS.toMillis(), TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private Metadata orUnavailable(Metadata known) {
        if (known == null) {
            throw new FederationException("the discovery document could not be loaded; trying again shortly");
        }
        return known;
    }

    private Metadata load(Instant now) {
        String issuer = provider.issuer().toString();
        Map<String, Object> json = json(get(URI.create((issuer.endsWith("/")
                ? issuer.substring(0, issuer.length() - 1) : issuer) + "/.well-known/openid-configuration"), null));
        if (!issuer.equals(json.get("issuer"))) {
            throw new FederationException("discovery document is for another issuer: " + json.get("issuer"));
        }
        Object methods = json.get("token_endpoint_auth_methods_supported");
        return new Metadata(endpoint(json, "authorization_endpoint"), endpoint(json, "token_endpoint"),
                endpoint(json, "jwks_uri"),
                json.get("userinfo_endpoint") == null ? null : endpoint(json, "userinfo_endpoint"),
                !(methods instanceof List<?> list) || list.contains("client_secret_basic"),
                Boolean.TRUE.equals(json.get("authorization_response_iss_parameter_supported")), now);
    }

    Tokens exchange(Metadata metadata, String code, URI redirectUri, String verifier) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "authorization_code");
        form.put("code", code);
        form.put("redirect_uri", redirectUri.toString());
        form.put("code_verifier", verifier);
        HttpRequest.Builder request = HttpRequest.newBuilder(metadata.tokenEndpoint())
                .header("Content-Type", "application/x-www-form-urlencoded");
        if (provider.clientSecret() != null && metadata.basicAuth()) {
            String credentials = encode(provider.clientId()) + ":" + encode(provider.clientSecret());
            request.header("Authorization", "Basic "
                    + Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8)));
        } else {
            form.put("client_id", provider.clientId());
            if (provider.clientSecret() != null) {
                form.put("client_secret", provider.clientSecret());
            }
        }
        Map<String, Object> json = json(send(request.POST(HttpRequest.BodyPublishers.ofString(form(form)))));
        if (!(json.get("id_token") instanceof String idToken)) {
            throw new FederationException("token response without id_token");
        }
        return new Tokens(idToken, json.get("access_token") instanceof String token ? token : null);
    }

    JWTClaimsSet verifyIdToken(Metadata metadata, String idToken, String nonce, Instant now) {
        try {
            SignedJWT jwt = SignedJWT.parse(idToken);
            verifySignature(metadata, jwt, now);
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            require(provider.issuer().toString().equals(claims.getIssuer()), "iss");
            require(claims.getAudience().contains(provider.clientId()), "aud");
            String azp = claims.getStringClaim("azp");
            require(azp == null ? claims.getAudience().size() == 1 : azp.equals(provider.clientId()), "azp");
            require(claims.getExpirationTime() != null
                    && now.isBefore(claims.getExpirationTime().toInstant().plus(CLOCK_SKEW)), "exp");
            require(claims.getIssueTime() != null
                    && !claims.getIssueTime().toInstant().isAfter(now.plus(CLOCK_SKEW)), "iat");
            require(Values.equal(nonce, claims.getStringClaim("nonce")), "nonce");
            require(claims.getSubject() != null && !claims.getSubject().isBlank(), "sub");
            return claims;
        } catch (ParseException e) {
            throw new FederationException("malformed ID token", e);
        }
    }

    /** UserInfo claims; empty if the provider has no such endpoint. */
    Map<String, Object> userInfo(Metadata metadata, Tokens tokens, String subject) {
        if (metadata.userinfoEndpoint() == null || tokens.accessToken() == null) {
            return Map.of();
        }
        Map<String, Object> claims = json(get(metadata.userinfoEndpoint(), tokens.accessToken()));
        // Without this check, a token of someone else could be slipped in (OpenID Connect Core §5.3.2).
        if (!subject.equals(claims.get("sub"))) {
            throw new FederationException("UserInfo is about another user");
        }
        return claims;
    }

    private void verifySignature(Metadata metadata, SignedJWT jwt, Instant now) {
        JWSAlgorithm algorithm = jwt.getHeader().getAlgorithm();
        // Never HMAC or "none": keys come from a public document.
        if (!JWSAlgorithm.Family.RSA.contains(algorithm) && !JWSAlgorithm.Family.EC.contains(algorithm)) {
            throw new FederationException("ID token uses algorithm " + algorithm);
        }
        Keys known = keys;
        if (known != null && !now.isBefore(known.loadedAt().plus(METADATA_TTL))) {
            known = null; // the provider may have withdrawn a key since
        }
        if (known != null && matches(known.set(), jwt)) {
            return;
        }
        if (known == null || !now.isBefore(known.loadedAt().plus(KEY_REFRESH))) {
            try {
                known = new Keys(JWKSet.parse(get(metadata.jwksUri(), null)), now);
            } catch (ParseException e) {
                throw new FederationException("malformed key set", e);
            }
            keys = known;
            if (matches(known.set(), jwt)) {
                return;
            }
        }
        throw new FederationException("ID token signature does not verify");
    }

    private static boolean matches(JWKSet set, SignedJWT jwt) {
        for (JWK key : new JWKSelector(JWKMatcher.forJWSHeader(jwt.getHeader())).select(set)) {
            try {
                JWSVerifier verifier = new DefaultJWSVerifierFactory()
                        .createJWSVerifier(jwt.getHeader(), ((AsymmetricJWK) key).toPublicKey());
                if (jwt.verify(verifier)) {
                    return true;
                }
            } catch (JOSEException e) {
                // unsuitable key; try the next one
            }
        }
        return false;
    }

    private static void require(boolean condition, String claim) {
        if (!condition) {
            throw new FederationException("ID token has a wrong or missing " + claim);
        }
    }

    private static URI endpoint(Map<String, Object> json, String name) {
        if (!(json.get(name) instanceof String value)) {
            throw new FederationException("discovery document lacks " + name);
        }
        try {
            return UpstreamProvider.requireSecure(URI.create(value));
        } catch (IllegalArgumentException e) {
            throw new FederationException("discovery document has a bad " + name, e);
        }
    }

    private String get(URI uri, String bearer) {
        HttpRequest.Builder request = HttpRequest.newBuilder(uri);
        if (bearer != null) {
            request.header("Authorization", "Bearer " + bearer);
        }
        return send(request);
    }

    private String send(HttpRequest.Builder builder) {
        HttpRequest request = builder.timeout(TIMEOUT).header("Accept", "application/json").build();
        CompletableFuture<HttpResponse<String>> exchange = http.sendAsync(request, info -> new LimitedBody());
        try {
            // The timeout of HttpRequest ends when the headers arrive; this one covers the body, too.
            HttpResponse<String> response = exchange.get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
            if (response.statusCode() != 200) {
                throw new FederationException(request.uri() + " answered " + response.statusCode());
            }
            return response.body();
        } catch (ExecutionException | TimeoutException e) {
            exchange.cancel(true);
            throw new FederationException("no usable response from " + request.uri(), e);
        } catch (InterruptedException e) {
            exchange.cancel(true);
            Thread.currentThread().interrupt();
            throw new FederationException("interrupted", e);
        }
    }

    /** Collects the body as text and gives up when it gets too large. */
    private static final class LimitedBody implements HttpResponse.BodySubscriber<String> {

        private final HttpResponse.BodySubscriber<String> text =
                HttpResponse.BodySubscribers.ofString(StandardCharsets.UTF_8);
        private Flow.Subscription subscription;
        private long received;

        @Override
        public CompletionStage<String> getBody() {
            return text.getBody();
        }

        @Override
        public void onSubscribe(Flow.Subscription s) {
            subscription = s;
            text.onSubscribe(s);
        }

        @Override
        public void onNext(List<ByteBuffer> buffers) {
            received += buffers.stream().mapToLong(ByteBuffer::remaining).sum();
            if (received > MAX_RESPONSE) {
                subscription.cancel();
                text.onError(new IOException("response is too large"));
            } else {
                text.onNext(buffers);
            }
        }

        @Override
        public void onError(Throwable t) {
            text.onError(t);
        }

        @Override
        public void onComplete() {
            text.onComplete();
        }
    }

    private static Map<String, Object> json(String body) {
        try {
            return JSONObjectUtils.parse(body);
        } catch (ParseException e) {
            throw new FederationException("response is not a JSON object", e);
        }
    }

    static String form(Map<String, String> values) {
        return values.entrySet().stream().map(e -> encode(e.getKey()) + "=" + encode(e.getValue()))
                .collect(Collectors.joining("&"));
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
