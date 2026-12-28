# Stability and upgrades

All modules share one [SemVer](https://semver.org/) version. Use the BOM, and never mix versions of
`tokido-identity-*`.

## What is supported

Every public type carries an [`@API`](https://github.com/apiguardian-team/apiguardian) annotation:

| Status | Meaning |
|---|---|
| `STABLE` | Changes incompatibly only in a new major version. |
| `EXPERIMENTAL` | May change in any minor version; the [changelog](changelog.md) lists it under "Breaking". |
| `INTERNAL` | Public only because other modules need it. May change in any version. Do not use it. |

**Since 1.0, everything supported is `STABLE`**; a new feature can start as `EXPERIMENTAL`. The build fails if a public type has
no annotation or a supported one exposes an internal one. It also compares the supported types with the latest release,
so a break cannot slip in unnoticed.

Besides Java types, the promise covers the configuration properties `tokido.identity.*`, the endpoint paths, the claims
in tokens, the event types, and the tables and columns of `schema.sql`. It does not cover log messages, `error_description` texts, the
look of the built-in pages, or the content of cookies.

## What a minor version may do

Write your code so that these additions do not break it:

- **Interfaces you implement** can get new methods, always with a default.
- **Records** such as `RegisteredClient` or `User` can get new components. The old constructors stay, but record
  patterns that list all components stop compiling, so prefer accessors. A store must save the new components; the
  contracts in `tokido-identity-test` check that. Run them against your own stores after every upgrade.
- **New event types, error codes and page views** can appear. Give a `switch` over them a default branch. A custom
  `InteractionRenderer` should extend `DefaultInteractionRenderer`.
- **Security fixes** can reject requests that used to work. The changelog says so.

Something supported is deprecated for at least one minor version before a major version removes it.

## Database upgrades

New tables and columns come with new versions, as statements at the end of `schema.sql`. Run them **before** you start the
new version. A minor version only adds what the previous one can ignore, so both can run side by side during a rolling
upgrade. Use new features only once every instance runs the new version. See [Database storage](guides/storage.md).

Sessions, codes and tokens survive an upgrade unless the changelog says otherwise. A login that is in progress may have to start again.

Access tokens also contain `login_at_ms` and `userinfo_claims`. These are internal: do not rely on them.

## Supported platforms

| | Versions |
|---|---|
| Java | 21 or newer |
| Spring Boot | 4.x (CI tests 4.2) and 3.5 |
| Database | PostgreSQL, tested in CI |

A minor version can drop a version that its vendor no longer supports.

Security fixes go into the latest minor version; see the
[security policy](https://github.com/tokido-io/tokido-identity/blob/main/SECURITY.md).
