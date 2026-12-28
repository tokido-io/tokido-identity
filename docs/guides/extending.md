# Extension points

Plugins are ordinary objects. In Spring Boot, declare them as beans (`@Order` sets their order); otherwise pass them to
`IdentityEngine.builder().register(...)`.

## ClaimsEnricher

Adds claims to a token while it is minted. The context tells you which token, grant, client, subject and
scopes are involved. Protocol claims (`iss`, `sub`, `aud`, `nonce`, `scope`, ...) cannot be set or overridden.
Your value wins over one a client requested with the `claims` parameter, so you can mask or reformat a user claim in ID
tokens; `/userinfo` returns what the `UserStore` holds.

```java
@Bean
ClaimsEnricher tenantClaim() {
    return ctx -> Map.of("tenant", tenantOf(ctx.client().clientId()));
}
```

## GrantHandler

Adds a grant type to the built-in ones, which use the same interface. Signal protocol errors by throwing
`OAuthException`. The handler runs only for clients that are registered for the grant. The example application has a complete one:
[`ApiKeyGrantHandler`](https://github.com/tokido-io/tokido-identity/blob/main/examples/idp-spring/src/main/java/io/tokido/identity/example/ApiKeyGrantHandler.java).

A client can use only the grants it is registered for, so there is no need to remove a built-in one. The engine builder's
`grantHandlers(...)` replaces the whole list, for example with `ClientCredentialsGrantHandler` and your own.

## EventListener

Receives logins, failed logins, logouts, consent answers, issued, refused and revoked tokens, and detected token theft. Use it for audit
logs, metrics and alerts. Events never contain tokens or passwords.

```java
@Bean
EventListener alertOnTheft(Alerts alerts) {
    return event -> {
        if (event instanceof IdentityEvent.ReuseDetected theft) {
            alerts.send("Token reuse for user " + theft.subject());
        }
    };
}
```

Listeners run on the request thread, so hand slow work to another thread. If one fails, the error is logged and the
request continues.

## AuthnStep and InteractionRenderer

A login step and the pages it shows; see [User login](login.md#your-own-login-steps).

## Storage

`ClientStore`, `KeyStore`, `UserStore`, `GrantStore`, `ConsentStore` and `EncryptionKeyStore` are the storage interfaces.
`tokido-identity-test` ships a contract test for each, e.g. `GrantStoreContract`: extend it in your tests to check your
implementation.
