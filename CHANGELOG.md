# Changelog

All notable changes to `tokido-identity-*`. The project follows a single SemVer line; during `0.x`,
minor versions may contain breaking changes, which are listed under **Breaking**.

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
