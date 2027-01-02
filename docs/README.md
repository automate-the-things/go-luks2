# go-luks2 docs

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

Documentation is organized as one feature folder per capability, not as flat
topic files. Each folder holds only the files that have content, drawn from
`architecture.md`, `engineering.md`, `cli.md`, `api.md` and `user.md`, each
with its own status banner and `Last verified:` stamp. **An agent picking up work on a feature reads its
folder before it reads code.**

## Index

[SPEC.md](SPEC.md) is the normative specification: purpose, boundaries, the
feature table every folder below is a row of, interfaces and release criteria.

| Folder | Covers |
|---|---|
| [volumes](volumes/) | Create, open, mount, close; package layout; the device layer; key custody; the error model; trust boundaries; the project-wide test strategy |
| [keyslots](keyslots/) | Keyslot structure, KDF, cost inheritance, removal |
| [recovery-keys](recovery-keys/) | Generated recovery credentials |
| [tokens](tokens/) | Header token metadata, key providers (FIDO2, helper commands) |
| [header](header/) | On-disk layout, binary header, JSON metadata, untrusted-header bounds, repair of the primary copy from the secondary |
| [dm-crypt-activation](dm-crypt-activation/) | Turning an unlocked volume key into `/dev/mapper/<name>`; the dm-crypt table; teardown |
| [kernel-keyring](kernel-keyring/) | Handing the volume key to dm-crypt through the kernel keyring; the startup preflight |
| [loop-devices](loop-devices/) | Attaching a regular file as a block device and detaching it |
| [filesystems](filesystems/) | Making, checking, repairing, detecting, mounting and unmounting filesystems |
| [wipe](wipe/) | Crypto-erase and full-device sanitization |
| [fips](fips/) | FIPS 140-3 mode, SHA-1 handling, `MigrateToFIPS` |
| [cryptsetup-interop](cryptsetup-interop/) | Compatibility policy, the two-way interop matrix |
| [public-surface-stability](public-surface-stability/) | Every public surface with its version (the `pkg/` packages, the `luks2` verbs, the token types written), the stability rule and the exported-API gate |
| [integrity](integrity/) | Authenticated segments: dm-crypt over dm-integrity, the supported cipher and integrity modes, what each detects |
| [keyslot-parameters](keyslot-parameters/) | Keyslot-area cipher and key size and the FIPS-migration digest as LUKS2 format parameters; see [architecture](keyslot-parameters/architecture.md) |
| [sbom](sbom/) | The license check of every module in the build |

[reference/](reference/README.md) is not a feature folder: it holds the
standards the code implements, copied from their publishers where the license
permits, with an index naming each one's revision and implementing package.

Each folder documents the API as shipped. Two checks in `test/tools/apidump`
hold the exported surface. `make api-diff` (part of `make ci`) checks that
every package under `pkg/` matches its listing in
`test/tools/apidump/surface/` exactly: a removed export fails as an
incompatible change, and an unrecorded addition fails until `make api-baseline`
records it. The same target checks that every export of the pre-1.0
`pkg/luks2` (`baseline/luks2.tsv`) went where its row in
`baseline/disposition-luks2.tsv` says, and that the `luks2` command surface
and the token JSON written match their goldens. The unit test
`TestEveryPkgExportIsNamedInAFeatureDoc` fails when an exported identifier of
any package under `pkg/` is named in no feature folder (a folder holding an
`api.md`) and is not listed in `test/tools/apidump/doc-exceptions.tsv`. Neither checks prose
against behavior; that is what each file's `Last verified:` stamp records.
The surfaces and the gate are described in
[public-surface-stability](public-surface-stability/architecture.md).

The package import graph is data, not prose: `.golangci.yml`'s `depguard`
section has one rule per package, and `pkg/luks2`'s rule also denies
`os/exec`, so the core cannot gain root-only or exec code without a lint
failure. `test/makefile/seamvars_test.go` refuses every package-level variable
of function or interface type under `pkg/` and `internal/` outside `errors.go`:
`pkg/luks2`'s seams live on `Volume`'s unexported `volumeSys`.

## Versioning policy

[Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). Tags carry
a `v` (`v1.0.0-rc.4`); the `VERSION` file does not (`1.0.0-rc.4`). A `-rc.N`
or `-alpha` suffix is a prerelease (lower precedence than the version it
precedes) and promises nothing outside this project: `-rc.N` says only "this
is what `1.1.0` will be unless a defect is found".

The `VERSION` file reads `1.0.3-rc.1`, which supersedes the alpha `1.0.3-alpha`.

How tags are made:

- Every push to `main` that CI passes is tagged by
  `.github/workflows/release-on-push.yml` as the next alpha: the highest `v*`
  tag that is not a release candidate, with its `-alpha` suffix dropped and
  PATCH + 1, with `-alpha`. With `v1.0.9-alpha` and `v1.1.0-rc.1` tagged that is
  `v1.0.10-alpha`; with `v1.1.0` tagged it is `v1.1.1-alpha`. `VERSION` does not
  change. A commit that already has a `v*` tag, or that does not descend from
  the commit of that highest tag, is not tagged.
- The first stable version is `v1.1.0`, and the next candidate is
  `v1.1.0-rc.1`. Alphas go on as `v1.0.N-alpha`, the line
  below it, so the candidate and the stable version sort above every alpha made
  before them, and Go never picks an older alpha over them.
- A release cut by hand uses `make release-alpha`, `make release-candidate`
  (`VERSION=vX.Y.Z-rc.N`) or `make release` (`VERSION=vX.Y.Z`); each refuses
  a tag of any other kind.
- `.github/workflows/release.yml` publishes a `v*` tag only when the tag
  agrees with `VERSION` (a dispatched `-alpha` tag must not be below it,
  unless `VERSION` names a candidate) and
  CI passed for the tagged commit on `main`.
- A release candidate is published in the project's own repository, which is
  public, as the GitHub release of its signed, annotated tag. Its source archive
  is the archive export of that tag and carries no lab value and no
  internal-only file. That guarantee is for the archive: the files it leaves out
  stay readable in the repository, at the tag and in its history, so what must
  not be public is never committed. The release row of [SPEC](SPEC.md#features)
  has the full conditions.

From `1.1.0`:

| Bump | Means |
|---|---|
| PATCH (`1.1.0` → `1.1.1`) | A fix. No exported API change, no change to what is written to disk. |
| MINOR (`1.1.x` → `1.2.0`) | New API, backward compatible. |
| MAJOR (`1.x` → `2.0.0`) | A breaking change. The module path gains `/vN`, so every consumer's import lines change with it; a major is taken deliberately, never mechanically. |

A breaking change is anything that can stop a correct consumer compiling or
change what it observes: a removed or renamed exported identifier, a changed
signature, a changed error a caller is documented to match, a refused input
that used to be accepted, or a change to what is written to a LUKS2 header.

### Until `1.1.0`

Backward compatibility is not a goal for any release candidate. API, on-disk
choices and CLI change when the design requires it, with no shims, migration
code or deprecated aliases: the cleanest API wins, and being stricter than
cryptsetup is acceptable. `CHANGELOG.md` marks such changes with `BREAKING:`
in the heading. This rule expires at the `1.1.0` release.

### From `1.1.0`

- A breaking change is a new major version, and its changelog heading carries
  `BREAKING:` and what a consumer must change.
- A breaking change lands with its consumers: dependent projects are updated,
  built and tested against it, bottom of the dependency graph up, before it
  is released.
- Published tags are never moved or deleted. A bad release is superseded by
  the next version.
- Versions only go up.
- The on-disk format is cryptsetup's. A header go-luks2 writes must open in
  cryptsetup and the reverse; breaking that is a defect, not a breaking
  change — see [cryptsetup-interop](cryptsetup-interop/architecture.md).

**Deprecation.** Until the platform's production release of version 1, the
release candidates included, there is no deprecation period: an API, verb or
flag is removed in the
release that announces it, with no shim or alias. From that release, nothing is
removed within a major version: a removal is first announced as deprecated,
with its deprecation period stated in the release notes, and is taken only in
a new major version; an upgrade from the previous release is tested in CI.
A security fix may break a public surface only when no compatible fix exists:
the project owner approves each case, and the release notes name the break,
the reason and what to use instead.
The rule, the surfaces it covers and the guards that enforce it are in
[public-surface-stability](public-surface-stability/architecture.md). The
interop contract is in
[cryptsetup-interop](cryptsetup-interop/architecture.md).

## Conversion state

Every document in this tree is a feature folder, this index, the
specification [SPEC.md](SPEC.md) or the
standards directory [reference/](reference/README.md);
no legacy topic file remains. Two further entries sit beside them:
`plans/` holds the implementation plans of complex rows and is left out of
every archive, and `licence-allowlist` is the list of allowed
dependency licenses that `make licence-check` reads. The test-strategy detail is in
[volumes/engineering.md](volumes/engineering.md#test-strategy), which the
other folders' test-strategy sections link to, and the releasability gate's
rules are the package documentation of `test/internal/labstrings`
(`go doc ./test/internal/labstrings`). The releasability gate scans the whole
tracked tree, so it does not depend on any docs path.
