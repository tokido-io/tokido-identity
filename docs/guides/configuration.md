# Configuration

## Spring Boot properties

| Property | Default | Meaning |
|---|---|---|
| `tokido.identity.issuer` | required | Issuer URL; every advertised endpoint derives from it. `https`, or `http` on loopback. |
| `tokido.identity.dev-keys` | `false` | Use an ephemeral signing key. Needs `tokido-identity-dev`. |
| `tokido.identity.access-token-ttl` | `PT1H` | Access-token lifetime. |
| `tokido.identity.token-audience` | the issuer | `aud` of access tokens. |

## Beans you can replace

Every default backs off when you define your own bean of the same type.

| Bean | Default |
|---|---|
| `KeyStore` | none; startup fails without one unless `dev-keys=true` |
| `ClientStore` | empty in-memory store if `tokido-identity-dev` is present, otherwise startup fails |
| `SecretHasher` | `Pbkdf2SecretHasher` |
| `TokenSigner` | `NimbusTokenSigner` (RS256) |
| `Clock` | system UTC |
| `ClaimsEnricher` | none; all beans are applied in `@Order` |

## Without Spring

```java
IdentityEngine engine = IdentityEngine.builder()
        .discoveryConfig(new DiscoveryConfig(URI.create("https://idp.example.com")))
        .keyStore(keyStore)
        .clientStore(clientStore)
        .secretHasher(new Pbkdf2SecretHasher())
        .tokenSigner(new NimbusTokenSigner())
        .build();
Router router = new Router(engine);   // HttpRequest in, HttpResponse out
```
