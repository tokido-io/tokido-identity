# User login

Define a `UserStore` bean and the starter enables `/authorize`, `/login`, `/end_session` and `/userinfo`: the OpenID Connect
authorization code flow with PKCE. Without one, those endpoints stay off.

## What you provide

| Bean | Purpose | In development |
|---|---|---|
| `UserStore` | Finds users by subject and by user name | `InMemoryUserStore` |
| `GrantStore` | Authorization codes, refresh tokens and revoked grants | in-memory with `tokido-identity-dev` |
| `EncryptionKeyStore` | AES-256 keys for the login and session cookies | generated when `dev-keys=true` |

`tokido-identity-test` has a contract test for each. The important one is `GrantStoreContract`: redeeming a code or
refresh token must be atomic, or a stolen one could be used twice.

```java
@Bean
UserStore userStore(PasswordHasher hasher) {
    var users = new InMemoryUserStore(hasher);
    users.register("alice-0001", "alice", "password", Map.of("name", "Alice", "email", "alice@example.com"));
    return users;
}
```

`subject` becomes the `sub` claim. It must never change or be reused, so do not use an e-mail address.

## Clients

```java
RegisteredClient spa = RegisteredClient.builder("my-spa")     // no secret: a public client
        .clientName("My app")
        .redirectUris("https://app.example.com/callback")
        .grantTypes("authorization_code")
        .scopes("openid", "profile", "email")
        .build();
```

- Redirect URIs are compared exactly. Native apps may vary the port of `http://127.0.0.1` and `http://[::1]` (RFC 8252).
- PKCE with `S256` is required. A confidential client that cannot send it can be registered with `requirePkce(false)`.

## Claims

`/userinfo` releases the user's claims by scope, as defined in
[OpenID Connect Core §5.4](https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims). Add your own scopes with
`tokido.identity.scope-claims`:

```yaml
tokido.identity.scope-claims:
  roles: groups, department
```

A client can also ask for single claims, at `/userinfo` or in the ID token, with the
[`claims` parameter](https://openid.net/specs/openid-connect-core-1_0.html#ClaimsParameter):

```json
{"id_token": {"email": {"essential": true}}, "userinfo": {"name": null}}
```

It gets a claim only if one of its registered scopes releases it; others are ignored. On the consent page the user sees
the scope the claim belongs to. Access tokens list claims requested for `/userinfo` in `userinfo_claims`.

Otherwise ID tokens carry only protocol claims. To always put more into them, use a
[`ClaimsEnricher`](extending.md#claimsenricher).

## Refresh tokens

A client gets a refresh token when it may use the `refresh_token` grant and the user logged in with the
`offline_access` scope:

```java
.grantTypes("authorization_code", "refresh_token")
.scopes("openid", "offline_access")
```

Each refresh token works once and the response contains the next one. If an old one is used again, someone copied it:
every token of that login is revoked and the user must log in again. A client must therefore store the new token before
using it, and must not refresh from two threads at once. Access tokens are signed JWTs; an API that only checks the
signature accepts a revoked one until it expires, so keep `access-token-ttl` short or let the API ask `/introspect`.

## Introspection and revocation

`POST /introspect` ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)) tells an API whether an access token is still
good, taking revocation, disabled users and deleted clients into account. The API needs its own client with a secret:

```bash
curl -u my-api:secret -d token=$ACCESS_TOKEN https://idp.example.com/introspect
```

Any client with a secret may ask about any token it holds, so an API must check `aud` in the answer itself.

`POST /revoke` ([RFC 7009](https://www.rfc-editor.org/rfc/rfc7009)) lets a client give up its own tokens, e.g. on
logout. Revoking a refresh token ends every token of that login; revoking an access token ends only that one.

## Consent

Register clients you do not run yourself with `.requireConsent(true)`. The user then sees which scopes the client asks
for and can allow or deny them. The answer is remembered in the `ConsentStore`; the user is asked again only for new
scopes. Any client can force the page with `prompt=consent`.

## Sessions

Login state and the session live in two encrypted cookies (`__Host-tokido-login`, `__Host-tokido-session`), so any
instance can continue a login and no session table is needed. A session lasts 8 hours by default. While a user is
disabled, their session, refresh tokens and, at `/userinfo` and `/introspect`, access tokens do not work. **Disable users
with** `users.save(user.disabled(Instant.now()))`, or they work again once the user is enabled.

**When a password is reset, end the earlier logins too**: `users.save(user.withPassword(hash, Instant.now()))`. This
sets `loginsValidFrom`; sessions and tokens from before that instant stop working. To end them without a new password,
set `loginsValidFrom` yourself. Your own `UserStore` must store this field, to the millisecond or finer, for it to work.

A login with the old password can slip through in the moment before the new row is committed. If the account was
compromised, call `users.save(user.withPassword(hash, Instant.now()))` a second time after the commit, with the same new
`hash`.

## Signing out

To sign a user out, a client sends the browser to `/end_session`
([RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)) with the user's ID token, which
may have expired:

```
/end_session?id_token_hint=eyJ...&post_logout_redirect_uri=https://app.example.com/bye&state=xyz
```

- Register each `post_logout_redirect_uri` with `.postLogoutRedirectUris(...)`; it is compared exactly. Without one, the
  user stays on a "signed out" page.
- The user is asked first if the request has no valid ID token of the signed-in user; otherwise any site could sign users
  out. A plain link to `/end_session` therefore works too.
- The user is also asked if the `post_logout_redirect_uri` is not registered. It is not followed.
- This ends the session in this browser. Refresh tokens keep working until the client revokes them, other applications
  keep their own sessions, and so does an upstream provider the user logged in with.

There is no session table, so a copy of the session cookie would stay valid until it expires. To end every session of a
user, set `loginsValidFrom` as described above.

## Your own login steps

A login is a list of `AuthnStep`s. Each looks at the request and answers with `Skip`, `Success`, `Prompt` (show a
page), `Redirect` (go to an external provider) or `Deny`. The first step must identify the user; later ones can demand
more:

```java
@Component
@Order(10)   // after the built-in password step, which has order 0
class OneTimeCodeStep implements AuthnStep {
    public String id() { return "otp"; }

    public AuthnResult authenticate(AuthnContext ctx) {
        String code = ctx.input().get("otp");
        if (code == null) {
            return new AuthnResult.Prompt("otp", null);
        }
        return verify(ctx.authentication().subject(), code)
                ? new AuthnResult.Success(new Authentication(ctx.authentication().subject(), ctx.now(), "2", Set.of("pwd", "otp")))
                : new AuthnResult.Prompt("otp", "invalid_code");
    }
}
```

A step that returns `Skip` because nobody is authenticated yet runs again once somebody is.

**With a session, no step runs.** If a step depends on the client, e.g. a one-time code only for the admin console,
override `acceptsSession`; otherwise a user who logged in to another client gets in without it:

```java
public boolean acceptsSession(AuthnContext ctx) {
    return !ctx.client().clientId().equals("admin") || ctx.authentication().amr().contains("otp");
}
```

**Changing the password in a step:** save `user.withPassword(hash, ctx.now())`. With a later time, the login it is part
of ends, too. For a compromised account, reset the password outside the login instead, with the second save described
above.

**Count attempts on the server**, e.g. per user in your database. The `state` a step keeps between pages is encrypted in
a cookie: users cannot read or change it, but can send an earlier one again, which resets a counter kept there.

Set `tokido.identity.password-login=false` to remove the built-in password step.

## Authentication levels

`acr` in the ID token says how well the user was authenticated. The values are yours to define. Give the password step
one with `tokido.identity.password-acr`, and return the levels your own step can reach from `AuthnStep.acrValues()`;
discovery then lists them in `acr_values_supported`.

A client asks for a level in two ways:

- `acr_values=2` is a wish. The login succeeds at any level, an existing session is used as it is, and the client must
  check `acr`.
- `claims={"id_token":{"acr":{"essential":true,"values":["2"]}}}` is a demand. A session of another level is not
  enough: the user logs in again. If the login does not reach the level either, the client gets the error
  `unmet_authentication_requirements`.

A step sees both in `context.request().acrValues()`, so the one-time code above could return `Skip` unless `"2"` is asked
for. The `acr` of an upstream provider is not taken over, so a federated login alone never meets a demand.

## Your own pages

Define an `InteractionRenderer` bean. It receives the view name (`login`, `login_options`, `consent`, `logout`, `logged_out`, `error`, or whatever your step prompts for)
and returns HTML. Extend `DefaultInteractionRenderer` to change only some pages. Escape every value.

## Before production

- Serve over `https`; the cookies then get the `Secure` flag and the `__Host-` prefix.
- **Throttle `/login`**, including `/login/callback/*`. The library does not: do it at your proxy, or in the `UserStore` (a
  successful login looks the user up twice) or your own step. This limits
  password guessing, and logins through a slow external provider, which occupy a thread for up to 10 seconds per
  call, with up to four calls per login. Limit `/token`, `/introspect` and `/revoke` too: checking a client secret is deliberately slow.
- Use a `GrantStore` and key stores shared by all instances. The in-memory ones are for development.
- If you use Spring Security in the same application, permit the endpoints above and disable its CSRF check for them.
