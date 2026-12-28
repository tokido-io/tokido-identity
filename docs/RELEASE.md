# Release runbook

One version for the whole reactor. Every roadmap increment is one minor release.

## Steps

1. PR: `scripts/set-version.sh 1.x.0`, remove the entries of the previous version from `api-changes.json`, date the section in `CHANGELOG.md`, sync `README.md` and `docs/`. Title: `release: 1.x.0`.
2. Approve and merge it. `release.yml` sees a version without a tag, tests and signs it, **publishes it to Maven Central**,
   then creates the tag and the GitHub release with the changelog section as notes.

Tags are named `tokido-identity-<version>`. Up to 0.11.0 they were `v<version>`; `v1.0.0` to `v1.1.0` belong to the
retired `tokido-core`, so never use that form again.

Maven coordinates are immutable, so approving such a PR is the release decision. To merge work without releasing it, keep
the version or use `1.x.0-SNAPSHOT`.

If a run fails before "Publish to Maven Central", fix the cause and start the workflow again by hand. If it failed during
that step, first look at [the deployment](https://central.sonatype.com/publishing/deployments): a published version cannot be
uploaded again; drop a failed deployment before the retry.

## Secrets used by `release.yml`

`GPG_PRIVATE_KEY`, `GPG_PASSPHRASE`, and `CENTRAL_TOKEN_USERNAME` / `CENTRAL_TOKEN_PASSWORD`
(falls back to `OSSRH_USERNAME` / `OSSRH_TOKEN`).

## Retired `tokido-core-*` artifacts

`tokido-core-*` 1.0.0–1.1.0 are on Maven Central. They are unmaintained; a final release whose POM description points to
`tokido-identity` is still to be published.
