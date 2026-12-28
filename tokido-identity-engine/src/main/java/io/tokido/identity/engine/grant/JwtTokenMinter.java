package io.tokido.identity.engine.grant;

import io.tokido.identity.authn.Authentication;
import io.tokido.identity.claims.ClaimsContext;
import io.tokido.identity.claims.ClaimsEnricher;
import io.tokido.identity.config.DiscoveryConfig;
import io.tokido.identity.engine.Json;
import io.tokido.identity.engine.management.ActiveTokens;
import io.tokido.identity.engine.util.Hashes;
import io.tokido.identity.grant.AccessTokenRequest;
import io.tokido.identity.grant.IdTokenRequest;
import io.tokido.identity.grant.MintedToken;
import io.tokido.identity.grant.TokenMinter;
import io.tokido.identity.key.KeyStore;
import io.tokido.identity.key.SigningKey;
import io.tokido.identity.signing.TokenSigner;
import org.apiguardian.api.API;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Supplier;

/**
 * Default {@link TokenMinter}: assembles the claims of access tokens (RFC 9068 {@code at+jwt}) and ID tokens,
 * runs the registered {@link ClaimsEnricher}s, and signs via the injected {@link TokenSigner}. Time comes from
 * the injected {@link Clock} and {@code jti} from the injected supplier, so minting is deterministic under test.
 *
 * <p>Protocol claims are reserved: an enricher can add claims but never set or override a reserved one, not even
 * one that is absent from the token.
 */
@API(status = API.Status.INTERNAL, since = "0.9.0")
public final class JwtTokenMinter implements TokenMinter {

    /** Claims neither enrichers nor grant handlers can set. */
    static final Set<String> RESERVED_CLAIMS = Set.of("iss", "sub", "client_id", "iat", "exp", "nbf", "jti", "scope",
            "aud", "azp", "grant_id", "nonce", "auth_time", "at_hash", "c_hash", "acr", "amr", "cnf", "act");

    private final TokenSigner signer;
    private final KeyStore keyStore;
    private final DiscoveryConfig config;
    private final Clock clock;
    private final Duration accessTokenTtl;
    private final Duration idTokenTtl;
    private final Set<String> defaultAudiences;
    private final Supplier<String> jtiSource;
    private final List<ClaimsEnricher> enrichers;

    public JwtTokenMinter(TokenSigner signer, KeyStore keyStore, DiscoveryConfig config, Clock clock,
                          Duration accessTokenTtl, Duration idTokenTtl, Set<String> defaultAudiences,
                          Supplier<String> jtiSource, List<ClaimsEnricher> enrichers) {
        this.signer = Objects.requireNonNull(signer, "signer");
        this.keyStore = Objects.requireNonNull(keyStore, "keyStore");
        this.config = Objects.requireNonNull(config, "config");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.accessTokenTtl = positive(accessTokenTtl, "accessTokenTtl");
        this.idTokenTtl = positive(idTokenTtl, "idTokenTtl");
        this.defaultAudiences = Set.copyOf(Objects.requireNonNull(defaultAudiences, "defaultAudiences"));
        this.jtiSource = Objects.requireNonNull(jtiSource, "jtiSource");
        this.enrichers = List.copyOf(Objects.requireNonNull(enrichers, "enrichers"));
    }

    @Override
    public MintedToken mintAccessToken(AccessTokenRequest request) {
        Objects.requireNonNull(request, "request");
        Instant issuedAt = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        Instant expiresAt = issuedAt.plus(accessTokenTtl);
        Set<String> audiences = new TreeSet<>(request.audiences().isEmpty() ? defaultAudiences : request.audiences());
        if (request.scopes().contains("openid")) {
            // The token must also be accepted by this provider's own UserInfo endpoint.
            audiences.add(config.issuer().toString());
        }

        Map<String, Object> claims = enriched(new ClaimsContext("access_token", request.grantType(),
                request.client(), request.subject(), request.scopes()));
        request.additionalClaims().forEach((k, v) -> putUnlessReserved(claims, k, v));
        claims.put("iss", config.issuer().toString());
        claims.put("sub", request.subject());
        claims.put("client_id", request.client().clientId());
        claims.put("iat", issuedAt.getEpochSecond());
        claims.put("exp", expiresAt.getEpochSecond());
        claims.put("jti", jtiSource.get());
        claims.put("scope", String.join(" ", new TreeSet<>(request.scopes())));
        claims.put("aud", new ArrayList<>(audiences));
        if (request.grantId() != null) {
            claims.put("grant_id", request.grantId());
        }
        return sign(claims, "at+jwt", issuedAt, expiresAt);
    }

    @Override
    public MintedToken mintIdToken(IdTokenRequest request) {
        Objects.requireNonNull(request, "request");
        Instant issuedAt = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        Instant expiresAt = issuedAt.plus(idTokenTtl);
        Authentication authentication = request.authentication();

        Map<String, Object> claims = enriched(new ClaimsContext("id_token", request.grantType(),
                request.client(), authentication.subject(), request.scopes()));
        // An enricher may mask or reformat a user claim, so its value wins.
        request.additionalClaims().forEach((k, v) -> {
            if (!claims.containsKey(k)) {
                putUnlessReserved(claims, k, v);
            }
        });
        claims.put("iss", config.issuer().toString());
        claims.put("sub", authentication.subject());
        claims.put("aud", request.client().clientId());
        claims.put("iat", issuedAt.getEpochSecond());
        claims.put("exp", expiresAt.getEpochSecond());
        claims.put("auth_time", authentication.authTime().getEpochSecond());
        if (request.nonce() != null) {
            claims.put("nonce", request.nonce());
        }
        if (authentication.acr() != null) {
            claims.put("acr", authentication.acr());
        }
        if (!authentication.amr().isEmpty()) {
            claims.put("amr", new ArrayList<>(new TreeSet<>(authentication.amr())));
        }
        if (request.accessToken() != null) {
            claims.put("at_hash", Hashes.leftHalfSha256(request.accessToken()));
        }
        return sign(claims, "JWT", issuedAt, expiresAt);
    }

    private Map<String, Object> enriched(ClaimsContext context) {
        Map<String, Object> claims = new LinkedHashMap<>();
        for (ClaimsEnricher enricher : enrichers) {
            Map<String, Object> extra = enricher.enrich(context);
            if (extra != null) {
                extra.forEach((k, v) -> putUnlessReserved(claims, k, v));
                claims.remove(ActiveTokens.LOGIN_AT);
            }
        }
        return claims;
    }

    private static void putUnlessReserved(Map<String, Object> claims, String name, Object value) {
        if (!RESERVED_CLAIMS.contains(name)) {
            claims.put(name, value);
        }
    }

    private MintedToken sign(Map<String, Object> claims, String type, Instant issuedAt, Instant expiresAt) {
        SigningKey key = keyStore.currentSigningKey();
        if (!key.toVerificationKey().validAt(clock.instant())) {
            throw new IllegalStateException("the current signing key " + key.kid() + " has expired");
        }
        return new MintedToken(signer.sign(Json.write(claims), key, type), issuedAt, expiresAt);
    }

    private static Duration positive(Duration ttl, String name) {
        Objects.requireNonNull(ttl, name);
        if (ttl.compareTo(Duration.ofSeconds(1)) < 0) {
            throw new IllegalArgumentException(name + " must be at least one second");
        }
        return ttl;
    }
}
