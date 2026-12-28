# Login through other providers

`tokido-identity-plugin-federation` adds buttons such as "Sign in with Google" to the login page. It works with any
OpenID Connect provider that publishes a discovery document.

## Set up

1. Choose a short id, e.g. `google`, and register your provider there as a client with the redirect URI
   `https://idp.example.com/login/callback/google`.
2. Add `io.tokido:tokido-identity-plugin-federation` next to the starter.
3. Configure it:

```yaml
tokido:
  identity:
    federation:
      google:
        issuer: https://accounts.google.com
        client-id: ...
        client-secret: ${GOOGLE_CLIENT_SECRET}
        label: Sign in with Google
```

The issuer must match the provider's discovery document exactly. For Microsoft Entra ID, use the URL of your tenant, not
`common`. To offer no local passwords, set `tokido.identity.password-login: false`.

## Local users

Everyone who logs in needs a local user. With `JdbcUserStore` or `InMemoryUserStore`, one is created on the first login
and its profile is updated on later ones. **Anyone with an account at the other provider can then log in**, so for a
public provider like Google decide whether that is what you want. For your own user table, or to admit only some people,
define a `FederatedAccounts` bean:

```java
@Bean
FederatedAccounts staffOnly(JdbcUserStore users) {
    FederatedAccounts create = new JustInTimeUsers(users, users::save, users::updateClaims);
    // "hd" is Google's claim for the Workspace domain.
    return identity -> "example.com".equals(identity.claims().get("hd")) ? create.resolve(identity) : Optional.empty();
}
```

When you create users yourself, set `loginsValidFrom` to `identity.loginAt()` or null. A later time ends the very login
that creates the user.

To keep someone out, disable their user. A deleted one is created again at the next login.

Existing users are never linked because the email address matches: whoever could set that address at the other provider
would take over the account.

## Security

Logins use the authorization code flow with PKCE, `state` and `nonce`. Each provider has its own callback path, so a
response from one is never accepted for another. ID tokens must be signed with a published RSA or EC key. If your
client asks for a fresh login (`prompt=login`, `max_age`), the request is passed on, and the login fails unless the
provider's `auth_time` confirms it. Providers that do not support this cannot serve such requests.

When a login fails, the user returns to the login page and the reason is written to the log.
