# Extension points

Plugins are ordinary objects. In Spring Boot, declare them as beans; otherwise pass them to
`IdentityEngine.builder()`.

## ClaimsEnricher

Adds claims to a token while it is minted. The context tells you which token, grant, client, subject and
scopes are involved. Protocol claims (`iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `client_id`, `scope`)
cannot be overridden.

```java
@Bean
ClaimsEnricher tenantClaim() {
    return ctx -> Map.of("tenant", tenantOf(ctx.client().clientId()));
}
```

## GrantHandler

Implements a grant type. Built-in grants use the same interface. Signal protocol errors by throwing
`OAuthException`. Pass handlers to `IdentityEngine.builder().grantHandlers(...)`; the list replaces the
built-in one, so include `new ClientCredentialsGrantHandler()` if you still want it.

## Storage

`ClientStore` and `KeyStore` are the storage interfaces. `tokido-identity-test` ships
`ClientStoreContract` and `KeyStoreContract`: extend them in your tests to check your implementation.
