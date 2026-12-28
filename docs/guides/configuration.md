# Configuration

## Spring Boot properties

| Property | Default | Meaning |
|---|---|---|
| `tokido.identity.issuer` | required | Issuer URL; every advertised endpoint derives from it. `https`, or `http` on loopback. |
| `tokido.identity.dev-keys` | `false` | Use ephemeral signing and cookie keys. Needs `tokido-identity-dev`. |
| `tokido.identity.access-token-ttl` | `PT1H` | Access-token lifetime. |
| `tokido.identity.token-audience` | the issuer | `aud` of access tokens. With the `openid` scope the issuer is always included. |
| `tokido.identity.id-token-ttl` | `PT5M` | ID-token lifetime. |
| `tokido.identity.refresh-token-ttl` | `P30D` | How long after a login its refresh tokens work, however often they are used. |
| `tokido.identity.code-ttl` | `PT1M` | Authorization-code lifetime. |
| `tokido.identity.interaction-ttl` | `PT15M` | Time a user has to log in. |
| `tokido.identity.session-ttl` | `PT8H` | Absolute session lifetime. |
| `tokido.identity.password-login` | `true` | Register the built-in password step. |
| `tokido.identity.password-acr` | none | [Authentication level](login.md#authentication-levels) (`acr`) a password login has in your policy. |
| `tokido.identity.scope-claims.<scope>` | none | User claims released by a custom scope. |
| `tokido.identity.federation.<id>.*` | none | [Other providers](federation.md): `issuer`, `client-id`, `client-secret`, `label`, `scopes`. |
| `tokido.identity.jdbc.master-key` | required with `tokido-identity-jdbc` | 32 bytes in Base64; encrypts the keys in the [database](storage.md). |
| `tokido.identity.jdbc.create-schema` | `false` | Create missing tables and columns at startup. |
| `tokido.identity.jdbc.users` | `true` | Keep users in the database, which enables user login. |
| `tokido.identity.jdbc.rotate-keys-after` | `P90D` | Age at which signing and cookie keys are replaced. |

## Beans you can replace

Every default backs off when you define your own bean of the same type. With [`tokido-identity-jdbc`](storage.md) and a
`DataSource`, the stores default to the database instead of what is listed here.

| Bean | Default |
|---|---|
| `KeyStore` | none; startup fails without one unless `dev-keys=true` |
| `ClientStore` | empty in-memory store if `tokido-identity-dev` is present, otherwise startup fails |
| `SecretHasher` | `Pbkdf2SecretHasher` |
| `TokenSigner` | `NimbusTokenSigner` (RS256) |
| `UserStore` | none; defining one enables [user login](login.md) |
| `GrantStore` | in-memory if `tokido-identity-dev` is present |
| `ConsentStore` | in-memory if `tokido-identity-dev` is present; without one, users are asked every time |
| `EncryptionKeyStore` | ephemeral if `tokido-identity-dev` is present and `dev-keys=true` |
| `PasswordHasher` | `Pbkdf2PasswordHasher` (600,000 iterations) |
| `AuthnStep` | the password step; all beans run in `@Order` |
| `InteractionRenderer` | `DefaultInteractionRenderer` |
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
        // these three enable user login
        .userStore(userStore)
        .grantStore(grantStore)
        .encryptionKeyStore(encryptionKeyStore)
        .build();
Router router = new Router(engine);   // HttpRequest in, HttpResponse out
```
