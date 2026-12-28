# Changelog

All notable changes to `tokido-identity-*`. The project follows a single SemVer line; during `0.x`,
minor versions may contain breaking changes, which are listed under **Breaking**.

## 1.0.0 — unreleased

The supported API is now stable: it changes incompatibly only in a major version
([what that covers](https://tokido-io.github.io/tokido-identity/stability/)). Nothing else changes from 0.11.

## 0.11.0 — 2026-12-28

### Security
Fixes from a security review of the whole code. The first three affect earlier versions, too; please update.
- `User.withPassword` and `loginsValidFrom` also end logins of the same second, and logins whose old password was still being checked. If the reset ends a session, it also ends the codes and tokens issued from it.
- With a session, no login step runs, so a step that applied only to some clients could be avoided by logging in to another client first. Override the new `AuthnStep.acceptsSession` in such a step.
- The engine checks that a client is registered for a grant type before it runs a custom `GrantHandler`.
- Signing keys past `notAfter` are no longer published, accepted or used.
- Federation loads the provider's keys anew every 12 hours, so withdrawn ones stop counting, and does not wait again for a provider that just failed.
- `JdbcClientStore.delete` also deletes the client's codes, refresh tokens and consent.
- `toString()` of types that hold tokens, secrets, codes or personal data no longer prints them.
- A disabled user who completes a login step is recorded as `LoginFailed` instead of `LoginSucceeded`.

### Added
- `User.disabled(Instant)` disables a user and ends the earlier logins, which would otherwise work again once the user is enabled.
- `FederatedIdentity.loginAt`, the time from which a new user's logins count.
- `SigningKey.privateKey` may be null if your own `TokenSigner` holds the key, e.g. in an HSM.
- Every public type is marked with `@API` as supported or `INTERNAL`, and [Stability and upgrades](https://tokido-io.github.io/tokido-identity/stability/) says what that means. CI compares the supported types with the latest release.

### Breaking
- A custom `TokenSigner` must implement `sign(claims, key, type)`; the variant without `type` is now the default method. The old default dropped `typ`, by which APIs tell access tokens from ID tokens.
- A login step or `FederatedAccounts` that creates a user or changes a password during the login must pass `AuthnContext.now` or `FederatedIdentity.loginAt` as `loginsValidFrom`. A later time, such as `Instant.now()`, ends the login it is part of.
- A client must be registered for a custom grant type in `allowedGrantTypes`, even if the `GrantHandler` does not check it.
- A user who logged in with 0.10 in the same second as their password reset, or as their first federated login, must log in again.
- `UserStoreContract` checks that a store keeps `loginsValidFrom` to the millisecond.
- Types that were public only for other modules are now marked `INTERNAL`, such as `Discovery`, `Json`, `JwtTokenMinter`, `UserTokens` and `Fixtures`. Nothing was removed, but they may change in any version.

## 0.10.0 — 2026-12-28

### Added
- The `claims` request parameter: clients can request single claims at UserInfo or in the ID token, within their registered scopes.
- Authentication levels: `tokido.identity.password-acr`, `AuthnStep.acrValues()`, `acr_values_supported` in discovery, and the error `unmet_authentication_requirements` when a client demands a level the login does not reach.
- Logout started by the client: `/end_session`, advertised as `end_session_endpoint`, `RegisteredClient.postLogoutRedirectUris` and the event `LoggedOut`.
- The OpenID Foundation's plans Config OP and RP-Initiated Logout OP run in CI next to Basic OP. All complete without a failure or a warning.

### Changed
- `JdbcSchema.create` also adds columns that are missing in tables of 0.9.0.

### Breaking
- Tables `tokido_code` and `tokido_refresh_token` have the new column `requested_claims`, and `tokido_client` has `post_logout_redirect_uris`. Run the `alter table` statements at the end of `schema.sql` before starting this version.
- A custom `GrantStore` must store the new field `claims` of `AuthorizationCode` and `RefreshToken`; the old constructors remain. `GrantStoreContract` checks it. Likewise a custom `ClientStore` and `RegisteredClient.postLogoutRedirectUris`.
- A custom `InteractionRenderer` that does not extend the default must handle the views `logout` and `logged_out`.

## 0.9.0 — 2026-12-28

The first release since 0.1.0. The versions 0.2.0 to 0.8.0 below were development milestones and are included.

### Security
- Fixes from a security review of the code developed since 0.1.0. A login step that skipped because nobody was authenticated yet runs again once somebody is, so a second factor cannot get lost by ordering; the built-in password step has `@Order(0)`.
- `User.loginsValidFrom` ends the sessions and tokens of earlier logins; `User.withPassword` sets it.
- Federation verifies `prompt=login` with `auth_time`.
- `JdbcUserStore.delete` also deletes the user's codes and refresh tokens.

### Added
- `tokido-identity-plugin-federation`: login through other OpenID Connect providers, with users created on first login. Configured in Spring Boot with `tokido.identity.federation.<id>.*`.
- `AuthnResult.Failed` returns the user to the login page with an error; the view `login_options` is shown when only external logins are configured.

### Changed
- A login step chosen by the user, or returned to by its external party, runs first, so the order of steps no longer matters for it.
- Built with Spring Boot 4.2; Spring Boot 3.5 is tested as well. Nimbus JOSE + JWT 10.11.
- `RefreshToken.issuedAt` is now `grantedAt`, the time of the login; successors keep it.

### Breaking
- Callbacks moved from `/login/callback` to `/login/callback/<step id>`. Step ids may contain only letters, digits, `-` and `_`.
- A custom `InteractionRenderer` that does not extend the default must handle the view `login_options`.
- Table `tokido_user` has the new column `logins_valid_from`, and `tokido_refresh_token.issued_at` is now `granted_at`.
- `JustInTimeUsers` takes a function that updates only the claims.

## 0.8.0 — 2026-12-28

### Added
- `tokido-identity-jdbc`: stores for clients, users, grants, consent and keys in PostgreSQL. Keys are encrypted with a master key and rotate by themselves; expired grants are deleted automatically.
- Spring Boot picks the module up when there is a `DataSource`. The example app has a `postgres` profile.

### Fixed
- JWKS members keep a stable order, so all instances serve identical bytes.

## 0.7.0 — 2026-12-28

### Added
- `/introspect` (RFC 7662) and `/revoke` (RFC 7009), advertised in discovery, and the `TokenRevoked` event.
- UserInfo rejects revoked access tokens and tokens of deleted clients.
- A `GrantStore` without a `UserStore` is allowed; it makes tokens of machine clients revocable.

### Breaking
- `GrantStore` has three new methods: `findRefreshToken`, `revokeAccessToken` and `isAccessTokenRevoked`.
- `UserInfoEndpoint` takes an `ActiveTokens`; `Discovery.build` takes additional metadata.

## 0.6.0 — 2026-12-28

### Added
- `EventListener` receives login, consent, token and token-theft events.
- `IdentityEngine.builder().register(...)` adds grants, login steps, claims enrichers and listeners to the defaults.
- Spring Boot: `GrantHandler` and `EventListener` beans are picked up. The example has a custom grant and an audit log.

### Breaking
- Spring Boot: `GrantHandler` beans, ignored before, are now registered. One for a built-in grant type fails at startup.
- `TokenEndpoint`, `UserTokens` and `AuthorizationEndpoint.Config` take an `Events`.

## 0.5.0 — 2026-12-28

### Added
- Consent page for clients registered with `requireConsent(true)`, remembered in a `ConsentStore`; `prompt=consent` and `consent_required`.

### Changed
- `prompt=consent` now shows the consent page for every client; it was ignored before.

### Breaking
- `RegisteredClient` and `AuthorizationEndpoint.Config` have a new component. The old `RegisteredClient` constructors remain.
- A custom `InteractionRenderer` that does not extend the default must handle the view `consent`.

## 0.4.0 — 2026-12-28

### Added
- `refresh_token` grant with rotation, reuse detection that revokes the whole login, and an absolute lifetime (`tokido.identity.refresh-token-ttl`, default 30 days). Issued for the `offline_access` scope.

### Breaking
- `GrantStore` has two new methods, `saveRefreshToken` and `redeemRefreshToken`.
- `AuthorizationCodeGrantHandler` takes a `UserTokens`.

## 0.3.0 — 2026-12-28

### Added
- Authorization code flow at `/authorize` with PKCE (`S256`), `state`, `nonce`, `prompt`, `max_age`, `login_hint`, `id_token_hint` and the `iss` response parameter (RFC 9207). It is enabled by a `UserStore`.
- ID tokens with `auth_time`, `amr`, `at_hash`; access tokens now have `typ: at+jwt` and, for users, `grant_id`.
- `/userinfo` (GET and POST) with RFC 6750 errors, standard scope claims, and custom ones through `tokido.identity.scope-claims`.
- Login page, password step, and single sign-on held in encrypted cookies; no session store.
- SPIs: `UserStore`, `GrantStore`, `EncryptionKeyStore`, `PasswordHasher`, `AuthnStep`, `InteractionRenderer`; contract tests for the stores.
- `RegisteredClient.builder(...)`, public clients (`token_endpoint_auth_method=none`), redirect URI rules.
- CORS on discovery, JWKS, `/token` and `/userinfo` for browser-based clients.
- The OpenID Foundation's Basic OP test plan runs against the example IdP on every pull request: 35 modules, no failures.

### Changed
- A repeated parameter on `/token` is rejected with `invalid_request` (RFC 6749 §3.2).
- Claims enrichers can no longer set `nonce`, `auth_time`, `acr`, `amr`, `at_hash`, `azp`, `grant_id` and other protocol claims.

### Breaking
- `RegisteredClient`, `HttpRequest`, `HttpResponse`, `TokenResponse`, `AccessTokenRequest` and `DiscoveryDocument` have more components. The old constructors remain; record patterns need updating.
- `AccessTokenMinter` is now `JwtTokenMinter` and also takes the ID-token lifetime.
- Spring: `DiscoveryController` is now `TokidoIdentityController`, registered through a handler mapping.

## 0.2.0 — 2026-12-28

### Added
- `POST /token` with the `client_credentials` grant (RFC 6749 §4.4), signed RS256 JWT access tokens (`jti`, `aud`, `scope`, `client_id`).
- Client registry: `ClientStore`, `RegisteredClient`, `SecretHasher` (default PBKDF2-HMAC-SHA256).
- Client authentication: `client_secret_basic` and `client_secret_post`.
- Plugin SPIs: `GrantHandler` and `ClaimsEnricher`.
- Spring Boot properties `tokido.identity.access-token-ttl` and `tokido.identity.token-audience`.
- Documentation site, generated from `docs/`.

### Fixed
- A `client_id` form parameter next to an HTTP Basic header is accepted when it matches; only a second credential is rejected.

## 0.1.0 — 2026-07-19

### Added
- Discovery (`/.well-known/openid-configuration`) and JWKS (`/jwks`) with RS256 signing.
- `KeyStore` and `TokenSigner` SPIs, Spring Boot starter, runnable example IdP, native-image smoke test.
