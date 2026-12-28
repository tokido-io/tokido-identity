# Release runbook

One version for the whole reactor. Every roadmap increment is one minor release.

## Steps

1. PR: `scripts/set-version.sh 0.x.0`, date the section in `CHANGELOG.md`, sync `README.md` and `docs/`. Merge as `release: 0.x.0`.
2. Publish a GitHub release with tag `v0.x.0` on that commit. This triggers `release.yml`, which refuses
   `SNAPSHOT` versions, verifies, signs, and uploads to the Sonatype Central Portal.
3. **Owner:** open [central.sonatype.com/publishing](https://central.sonatype.com/publishing/deployments),
   inspect the validated deployment and press *Publish*. `autoPublish` is `false` because Maven coordinates are immutable.
4. PR: `scripts/set-version.sh 0.(x+1).0-SNAPSHOT`.

A green `Release` run therefore means *uploaded*, not *available on Maven Central*. Check with:

```bash
curl -s https://repo1.maven.org/maven2/io/tokido/tokido-identity-bom/maven-metadata.xml
```

## Secrets used by `release.yml`

`GPG_PRIVATE_KEY`, `GPG_PASSPHRASE`, and `CENTRAL_TOKEN_USERNAME` / `CENTRAL_TOKEN_PASSWORD`
(falls back to `OSSRH_USERNAME` / `OSSRH_TOKEN`).

## Retired `tokido-core-*` artifacts

`tokido-core-*` 1.0.0–1.1.0 are on Maven Central. They are unmaintained; a final release whose POM description points to
`tokido-identity` is still to be published.
