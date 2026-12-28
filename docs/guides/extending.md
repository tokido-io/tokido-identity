# Extension points

Plugins are ordinary objects. In Spring Boot, declare them as beans; otherwise pass them to
`IdentityEngine.builder()`.

## ClaimsEnricher

Adds claims to a token while it is minted. The context tells you which token, grant, client, subject and
scopes are involved. Protocol claims (`iss`, `sub`, `aud`, `nonce`, `scope`, ...) cannot be set or overridden.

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

## AuthnStep and InteractionRenderer

A login step and the pages it shows; see [User login](login.md#your-own-login-steps).

## Storage

`ClientStore`, `KeyStore`, `UserStore`, `GrantStore` and `EncryptionKeyStore` are the storage interfaces.
`tokido-identity-test` ships a contract test for each, e.g. `GrantStoreContract`: extend it in your tests to check your
implementation.
