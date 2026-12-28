# Contributing to Tokido Identity

## Build

```bash
git clone https://github.com/tokido-io/tokido-identity.git
cd tokido-identity
mvn verify        # compile, test, 90% line-coverage gate
```

Java 21+, Maven 3.9+. Docs: `pip install -r docs/requirements.txt && mkdocs serve`.

## Workflow

1. For non-trivial changes, open an issue first.
2. Branch, change, open a PR against `main`. One concern per PR; fill in the template.
3. CI must be green and review comments resolved. Maintainers squash-merge, so the PR title becomes the
   commit subject: use [Conventional Commits](https://www.conventionalcommits.org/) (`feat(engine): …`).
4. Do not force-push after review has started.

**Security issues:** never open a public issue; see [SECURITY.md](SECURITY.md).

## Code conventions

- Records for value types; `final` fields; immutable collections from public methods; package-private by default.
- No Lombok. No framework imports outside `adapters/` (ArchUnit fails the build). No `ServiceLoader` or reflection in core.
- `tokido-identity-api` has no runtime dependencies. New runtime dependencies elsewhere need an issue first.
- SPIs are synchronous ([ADR-0002](docs/adr/0002-sync-spis.md)). The engine takes time and randomness by injection.
- Public types carry Javadoc and an `@API` status. Secrets never appear in logs or exception messages.

## Tests

- Write the failing test first. Name tests after behaviour: `rejects_replayed_code`, not `testCode`.
- A new storage SPI comes with a `*Contract` base class in `tokido-identity-test`; the dev store must pass it.
- Protocol behaviour also needs an end-to-end test through the Spring adapter.
- The OIDF suite pass rate must not regress (`oidc-conformance` workflow). To run it locally you need Docker:
  `mvn -pl tokido-identity-conformance -am -Poidf-conformance verify`.

## Docs are part of the change

A PR that changes behaviour updates, in the same PR: the relevant page in `docs/` (the
[site](https://tokido-io.github.io/tokido-identity/) is generated from it), `CHANGELOG.md`, and, if the
capability list or modules change, `README.md`.

## Adding a module

Inherit the parent version, add it to the root `<modules>`, `tokido-identity-bom`, the module table in
`README.md`, and the artifact check in `.github/workflows/release.yml`. Do not publish empty modules.

## Versions and decisions

All modules share one [SemVer](https://semver.org/) version. In `0.x`, a minor version may break the API; the changelog
lists it under "Breaking". From 1.0, only major versions will. Mark every public type with `@API`
([what it means](docs/stability.md)). `mvn verify -P api-check -DskipTests` compares the supported types with the latest
release before the version in the pom; explain an intended break in `api-changes.json`, and remove the explanations of
the previous version when you raise the version. Maintainers ([CODEOWNERS](.github/CODEOWNERS)) decide by
agreement on the issue or PR; decisions that shape the architecture get an [ADR](docs/adr/).

Releases are cut by maintainers: [docs/RELEASE.md](docs/RELEASE.md).
