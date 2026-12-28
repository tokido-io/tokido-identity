# Tokido Identity

A framework for building your own OIDC/OAuth 2.x identity provider **in code**, for Java 21+.
You supply storage and authentication; the framework owns the protocol.

It is a library, not a configure-and-run product. Everything is a plain Java interface you implement and
register: clients, keys, grant types, claims.

## What works today

| Capability | Since |
|---|---|
| Discovery and JWKS, RS256 signing, key rotation | 0.1 |
| `client_credentials` grant, Basic/POST client authentication | 0.2 |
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
completes without a failure or a warning; see [Conformance](conformance.md). Next: the stable 1.0 API; see the
[roadmap](ROADMAP.md).

## Design in one picture

```
adapters/              Spring Boot starter (endpoints + bean discovery)
   │
tokido-identity-http   transport-neutral: HttpRequest → engine → HttpResponse
   │
tokido-identity-engine framework-free protocol engine, default Nimbus signer
   │  SPIs
tokido-identity-api    interfaces and value types you implement; no runtime dependencies
```

The engine has no framework imports (enforced by ArchUnit) and takes its clock and random sources by
injection, so it is testable without a server and compiles to a GraalVM native image.

Start with the [Quickstart](quickstart.md).
