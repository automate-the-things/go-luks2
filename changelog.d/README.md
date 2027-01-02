# changelog.d

One file per feature, `changelog.d/<feature>.md`, named as in the
[feature list](../docs/SPEC.md#features). It holds what changed for a user or a
caller since the last release. A pull request that changes a feature adds to
or edits that feature's file; `CHANGELOG.md` is not edited by hand.

## Format

A file starts with the Keep a Changelog heading its entries belong under, so
assembly is concatenation:

```markdown
### Fixed

- **<feature>**: <outcome>. ([#N](../../issues/N))
```

- At most two sentences: the outcome for the reader and what to do about it,
  not how it was built.
- If the file already has an entry for the same change, edit that entry.
- A change to CI, lint, tests or tooling alone gets no entry.
- Dependency updates are one entry in `maintenance.md`, kept current: the
  versions since the last release, a new minimum Go version and any fixed
  vulnerability.

Headings: `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`.
Mark a breaking change in the heading:

```markdown
### Changed — BREAKING: `Config.Requirements` is now `*Requirements`
```

## Release

```bash
make changelog-assemble VERSION=vX.Y.Z-rc.N
```

(`vX.Y.Z-alpha` or `vX.Y.Z` for the other kinds.) This inserts a
`## [X.Y.Z-rc.N] - <date>` section built from the feature files
into `CHANGELOG.md`, below `## [Unreleased]`, and deletes them
(`README.md` stays). It also records the public surfaces of the release in
`docs/public-surface-stability/released.json`, moves the
[approved breaks](../docs/public-surface-stability/architecture.md#at-a-release)
to the released part of `approved-breaks.json` and names each one first in the
section. Commit all of it in one commit before tagging: `release.yml` takes the release
notes from that section of the committed `CHANGELOG.md`. It publishes only if
the tagged commit is on main and CI's gate passed for that commit; it waits for
CI if CI is still running.

Then tag with the one target for the kind. Each refuses the other two kinds and
names the right target:

```bash
make release-alpha                            # the next alpha: PATCH + 1 on the highest vX.Y.Z-alpha tag
make release-alpha     VERSION=vX.Y.Z-alpha   # an alpha you name, e.g. a MINOR bump
make release-candidate VERSION=vX.Y.Z-rc.N    # a release candidate
make release           VERSION=vX.Y.Z         # a final release
```

`release-alpha` with no `VERSION` prints the version it derived before it writes
anything. The changelog section must already exist for that version: the
changelog guard names the missing heading, and `make changelog-assemble
VERSION=<that version>` creates it. All three targets refuse while an approved
break has not been moved. `release-alpha` also refuses when
there is no alpha tag to count from or when a final release already
sits at or above the result; a release candidate does not count. `release-candidate` and `release` always need
`VERSION`.

The `## [Unreleased]` section that predates these files is not touched by
assembly. Move any entries still in it into the new section by hand before
tagging. New entries go here.
