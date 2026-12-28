# Tokido Identity

A framework for building your own OIDC/OAuth 2.x identity provider in Java — pluggable, conformant, native-ready.

[![CI](https://github.com/tokido-io/tokido-identity/actions/workflows/ci.yml/badge.svg)](https://github.com/tokido-io/tokido-identity/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/tokido-io/tokido-identity/graph/badge.svg)](https://codecov.io/gh/tokido-io/tokido-identity)
[![OIDC conformance](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/tokido-io/tokido-identity/gh-pages/badges/conformance.json)](https://github.com/tokido-io/tokido-identity/actions/workflows/oidc-conformance.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

You supply storage and authentication; the framework owns the protocol. It is a library, not a
configure-and-run product like Keycloak.

**Status: 0.x.** APIs may change between minor versions; changes are listed in the [changelog](CHANGELOG.md).
What is supported, and what 1.0 will promise: [Stability and upgrades](docs/stability.md).

**[Documentation](https://tokido-io.github.io/tokido-identity/)** ·
[Quickstart](docs/quickstart.md) · [Roadmap](docs/ROADMAP.md) · [Example app](examples/idp-spring/README.md)

## What works

| Capability | Since |
|---|---|
| Discovery and JWKS, RS256 signing, key rotation | 0.1 |
| `client_credentials` grant; Basic and POST client authentication | 0.2 |
| Pluggable grants (`GrantHandler`) and claims (`ClaimsEnricher`) | 0.2 |
| Authorization code flow with PKCE, ID tokens, login page, single sign-on | 0.3 |
| UserInfo, scope-to-claims mapping, CORS for browser apps | 0.3 |
| Pluggable login steps (`AuthnStep`) and pages (`InteractionRenderer`) | 0.3 |
| Refresh tokens with rotation and reuse detection | 0.4 |
| Consent for third-party clients | 0.5 |
| Security events (`EventListener`) and custom grants as beans | 0.6 |
| Token introspection and revocation | 0.7 |
| Database storage with encrypted, self-rotating keys | 0.8 |
| Login through other OpenID Connect providers | 0.9 |
| Single claims (`claims` parameter) and authentication levels (`acr`) | 0.10 |
| Logout started by the client | 0.10 |

Every module of the OpenID Foundation's Basic OP, Config OP and RP-Initiated Logout OP test plans
completes without a failure or a warning ([results](docs/conformance.md)). The project is not certified yet;
certification is the last step before 1.0. Next: the stable 1.0 API; see the [roadmap](docs/ROADMAP.md).

## Modules

| Artifact (`io.tokido`) | Description |
|---|---|
| `tokido-identity-bom` | Bill of materials |
| `tokido-identity-api` | SPIs and protocol value types; no runtime dependencies |
| `tokido-identity-engine` | Framework-free protocol engine and default Nimbus signer |
| `tokido-identity-http` | Transport-neutral HTTP layer |
| `tokido-identity-spring-boot-starter` | Spring Boot endpoints and auto-configuration |
| `tokido-identity-jdbc` | Stores for PostgreSQL |
| `tokido-identity-plugin-federation` | Login through other OpenID Connect providers |
| `tokido-identity-dev` | In-memory stores. **Development only.** |
| `tokido-identity-test` | Fixtures and store contract tests |

## Try it

```bash
git clone https://github.com/tokido-io/tokido-identity.git && cd tokido-identity
mvn -q install -DskipTests && mvn -f examples/idp-spring/pom.xml spring-boot:run

curl -u demo-client:demo-secret -d grant_type=client_credentials -d scope=read http://localhost:8080/token
```

Building needs Java 21+ and Maven 3.9+: `mvn verify`.

The former TOTP/recovery MFA library is kept under [`parked/`](parked/README.md), outside the build.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Apache 2.0, see [LICENSE](LICENSE).
