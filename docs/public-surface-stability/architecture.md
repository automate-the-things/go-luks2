# Public-surface stability — Architecture

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.
>
> **This folder is not complete.** It holds this page only: the surfaces, the
> stability rule and the guards in place today. An engineering page comes with
> the row's remaining work, when the rule for changes after the platform's
> production release of version 1 takes effect. The verbs,
> flags and Go API are documented in
> the feature folders linked below, not here.

What go-luks2 promises to keep, the version each promise is made under, and
the guards that fail the build when a change breaks one. This is the SPEC row
`public-surface-stability` ([SPEC.md](../SPEC.md#features)).

## Versions

There is one version for everything below. The module is one Go module,
`github.com/jeremyhahn/go-luks2`; its version is the `VERSION` file
(`1.0.3-rc.1` today) and the matching `v` tag (`v1.0.3-rc.1`). The six `pkg/`
packages are versioned together under [Semantic Versioning
2.0.0](https://semver.org/spec/v2.0.0.html), as the [versioning
policy](../README.md#versioning-policy) states. `luks2 version` (also
`--version`, `-v`) prints the same version, `luks2 version <version>`, set at
build time.

The on-disk format is not a surface of this project. It is cryptsetup's LUKS2
format, and it is never versioned here: a header go-luks2 writes opens in
cryptsetup and the reverse, and breaking that is a defect, not a version bump
(see [cryptsetup-interop](../cryptsetup-interop/architecture.md)).

## The Go packages

| Import path | What it is | Feature folder | Listing |
|---|---|---|---|
| `github.com/jeremyhahn/go-luks2/pkg/luks2` | The library: format, open, unlock, keyslots, tokens, recovery keys, headers, the dm-crypt target a mapping is built from, crypto-erase (`Volume.Erase`, `erase.go`) | [volumes](../volumes/), [keyslots](../keyslots/), [tokens](../tokens/), [recovery-keys](../recovery-keys/), [header](../header/), [fips](../fips/), [integrity](../integrity/), [keyslot-parameters](../keyslot-parameters/) | `test/tools/apidump/surface/luks2.tsv` |
| `github.com/jeremyhahn/go-luks2/pkg/dmcrypt` | The dm-crypt mapping: table, activation (`activate.go`), teardown | [dm-crypt-activation](../dm-crypt-activation/), [kernel-keyring](../kernel-keyring/), [integrity](../integrity/) | `test/tools/apidump/surface/dmcrypt.tsv` |
| `github.com/jeremyhahn/go-luks2/pkg/keyprovider` | Key providers whose credential comes from outside the process: a helper command, FIDO2 through the libfido2 helpers | [tokens](../tokens/) | `test/tools/apidump/surface/keyprovider.tsv` |
| `github.com/jeremyhahn/go-luks2/pkg/loop` | Loop devices: attach a file as a block device, detach | [loop-devices](../loop-devices/) | `test/tools/apidump/surface/loop.tsv` |
| `github.com/jeremyhahn/go-luks2/pkg/filesystem` | Make, check, repair, detect, mount and unmount filesystems | [filesystems](../filesystems/) | `test/tools/apidump/surface/filesystem.tsv` |
| `github.com/jeremyhahn/go-luks2/pkg/wipe` | Full-device sanitization: pattern passes and their verification (crypto-erase is `pkg/luks2`'s) | [wipe](../wipe/) | `test/tools/apidump/surface/wipe.tsv` |

Each listing is the package's exported API in the format `apidump dump`
writes: one fact per line, as kind, name, declaring file. A line of kind
`func`, `method`, `type`, `iface`, `alias`, `var` or `const` names an exported
identifier. The other kinds describe what an identifier stands for, one line
each, so a failing check names what changed:

- `sig`: a function or method signature, with its type parameters, the
  parameter and result types, `...` for a variadic parameter and the
  receiver's pointer (`sig (*Volume).Close func() error`). Parameter names
  are not part of the API and are not recorded.
- `field`: an exported struct field with its type and quoted tag; `embed`: an
  embedded field or interface, or the type terms of a constraint; `opaque`: a
  struct that has unexported fields. Those are not listed one by one, but
  adding the first one breaks an unkeyed literal.
- `ifacesig`: an interface method's signature; `underlying`: the type a
  defined non-struct type stands for (`underlying KDFType string`);
  `typeparams`: a generic type's type parameters.
- `vartype`: a variable's type; `constval`: a constant's type and exact value,
  with `iota` resolved (`constval DefaultKeySize untyped int = 512`).
- `fields KDFParams{Type,Hash,...}` and `ifacemethods KeyProvider{...}` list a
  struct's field names and an interface's method names on one line.

A type from another package is written with its import path (`time.Duration`,
`github.com/jeremyhahn/go-enclave.ByteAccess`), so renaming an import changes
no line, and moving a declaration between files changes only the file
column, which the check ignores. A declaration present under any build
constraint is listed, and a name declared differently under two constraints
has both descriptions. An exported declaration `apidump` cannot describe
fails the dump; it is never left out.

Nothing under `internal/` or `cmd/` is a Go surface by itself, but several
exported types are aliases of internal ones (`Key`, `Error`,
`LockTimeoutError`, `NotLockedMemoryError`, `KDFCalibrationError`,
`DroppedEntry` and `LegacyToken` in `pkg/luks2`; `Error` in every other
`pkg/` package; `LockTimeoutError` in `pkg/wipe`). For an alias, the listing records the target (`aliasof Key
= github.com/jeremyhahn/go-luks2/internal/volkey.Key`) and, when the target is
a type of this module, the target's exported fields, its methods and the
fields and methods promoted from the types it embeds, under the alias's name.
A change to an aliased type's fields or methods therefore fails the
exported-API gate like a change to a type declared in `pkg/`.

## The `luks2` command

Every verb the command registers (`internal/cli.RegisteredVerbs`), plus the
global `help` and `version` forms, with the feature page that holds its flags
and output. The flags and output are documented there, once, not copied here.

| Verb | Flags and output |
|---|---|
| `create`, `open`, `close`, `mount`, `unmount`, `info` | [volumes/cli.md](../volumes/cli.md) |
| `keyslots`, `testkey`, `addkey`, `changekey`, `removekey`, `killslot` | [keyslots/cli.md](../keyslots/cli.md) |
| `recovery generate`, `recovery add`, `recovery verify` | [recovery-keys/cli.md](../recovery-keys/cli.md) |
| `token list`, `token show`, `token export`, `token import`, `token remove`, `token free`, `token exists`, `token count` | [tokens/cli.md](../tokens/cli.md) |
| `wipe` | [wipe/cli.md](../wipe/cli.md) |
| `header show`, `header secondary`, `header restore`, `isluks` | [header/cli.md](../header/cli.md) |
| `help` (`--help`, `-h`), `version` (`--version`, `-v`) | [volumes/cli.md](../volumes/cli.md) |

The exit statuses every verb shares are in
[volumes/cli.md](../volumes/cli.md#exit-status); the FIPS-mode behavior of
the verbs is in [fips/cli.md](../fips/cli.md).

The checked listing of this surface is
`internal/cli/testdata/surface/luks2-cli.tsv`: one line per verb, per flag
(verb, name, kind, default) and per error of the exit-status table, plus the
global `help` and `version` forms. The global forms are found by running each
candidate through the dispatcher, so a form dropped from it drops out of the
listing. The machine-readable output scripts read is pinned beside it in
`internal/cli/testdata/surface/*.golden`, and `surplus-arguments.golden` holds
what each verb, and the global forms, do with a surplus positional argument
and a surplus option: ignored or refused. The text people read is recorded
there too: `text-info-*.golden`, `text-keyslots-*.golden`,
`text-token-list-*.golden` and `text-header-show-*.golden` hold all that
`info`, `keyslots`, `token list` and `header show` print for a PBKDF2 volume
(`*-pbkdf2`, two keyslots and a token) and an Argon2id volume (`*-argon2id`,
no token). A change to this text is noticed and has to be recorded.

## Token types written into a header

A token's `type` string is read by other tools (cryptsetup, systemd), so the
types this library writes are a surface of their own.

| Type | Written by | Constant |
|---|---|---|
| `systemd-fido2` | the token a `keyprovider.FIDO2` provider records (`FIDO2.Token`), in the spelling systemd-cryptenroll writes | `keyprovider.TokenTypeFIDO2` |
| `systemd-recovery` | `Volume.AddRecoveryKey` and `luks2 recovery add` | `luks2.TokenTypeRecovery` |
| caller-chosen | the command key provider, when the caller passes `keyprovider.WithToken`; the type is the caller's, not this library's | none |

`luks2 token import` stores a token the operator supplies; its type is the
operator's, not one this library writes.

## The stability rule

**Until the platform's production release of version 1**, any surface above
may change, in a release candidate too, with no
compatibility or migration code: no shims, no deprecated
aliases, no upgrade path. The cleanest API wins.

**From that release:**

- no removal or incompatible change within a major version;
- additive change only (a new export, verb, flag or token type);
- a deprecated name keeps working until the next major version, and through
  at least two minor releases after the one that deprecates it; the release
  notes state the period;
- an upgrade from the previous release tested in CI;
- a security fix may break a surface only when no compatible fix exists: the
  project owner approves each case, and the release notes name the break, the
  reason and what to use instead. An approved break must be recorded in
  `approved-breaks.json` beside this page, in the change that makes the break,
  with the surface, the exact change, the release, the reason, what to use
  instead and the reference of the approval. A guard accepts exactly that
  change, until its release an entry that matches no difference fails the
  build, the project owner approves each change to the list, and recording a
  listing or a golden again accepts no break ([the entries](#approved-breaks)).
  After its release an entry stays in the released part of the list
  (`released`), as the record for the guards that compare with older releases.
  The release notes are written from the entries
  ([at a release](#at-a-release));
- when a draft standard a surface follows changes, the new form is added beside
  the old one, and both are written and tested until the old one may go.

What counts as incompatible is the list in the [versioning
policy](../README.md#versioning-policy): a removed or renamed export, a
changed signature, a changed error a caller is documented to match, a refused
input that used to be accepted, a change to what is written to a LUKS2
header.

## Guards

Each guard fails the build on an incompatible change.

- **The exported-API gate.** `make api-diff` (part of `make ci`, and the
  "API-diff gate" step of CI) runs `apidump surface test/tools/apidump/surface ./pkg`:
  every package under `pkg/` must match its listing exactly. A listed line
  gone from the API fails as `removed (incompatible)`, naming the line: a
  changed parameter, result, field type or tag, constant value, or member of
  an aliased type removes its old description line; an API line not listed
  fails as `added (record it: make api-baseline)`; a package without a listing,
  or a listing without a package, fails too. The unit test
  `TestSurfaceBaselinesMatchTheTree` runs the same check, so `go test ./...`
  holds it as well. The same target still checks the pre-1.0 `pkg/luks2`
  redesign dispositions (`test/tools/apidump/baseline/`).

  To record a deliberate change, run `make api-baseline`, which rewrites every
  listing from the tree, and commit the listing diff with the change: the
  reviewer sees each removed line as a removed line. Before the
  platform's production release of version 1 a removal is allowed; from it, a
  removed line in a listing diff needs a new major version or an entry in the
  list of approved breaks.
- **The `luks2` command gate.** `make api-diff` also runs `TestCLISurface`
  (`internal/cli/surface_test.go`). It runs every registered verb with no
  arguments under a test seam in the flag parser, which records the flags the
  verb declares (name, kind, default) and stops before any argument is
  consumed; a verb that declares no flags must refuse the call with a usage
  error, so the probe never reaches a device. The verbs, the flags, the
  global `help` and `version` forms and every error of the exit-status table
  (`exitTable`) are compared with `internal/cli/testdata/surface/luks2-cli.tsv`
  with the semantics of the exported-API gate: `removed (incompatible)` and
  `added (record it: make api-baseline)`. `TestCLISurfaceMachineOutput` holds,
  byte for byte, the bare numbers of `token free` and `token count`, the
  indented JSON of `token show` and `token export` for a `systemd-recovery`
  token, and the exit statuses of `token exists` (present, absent) and
  `isluks` (LUKS2, not LUKS2). `TestCLISurfaceTextOutput` holds, byte for
  byte, the text of `info`, `keyslots`, `token list` and `header show` for two
  volumes of an earlier release (`pkg/luks2/testdata/releases`), with the
  volume's temporary path written as `<device>`. The version line is compared
  whole with the version the command was built with.
  `TestCLISurfaceSurplusArguments` appends a
  surplus word, then a surplus option, to a valid call of every registered
  verb and compares the result, ignored or refused, with
  `surplus-arguments.golden`; a verb with no case fails it.
- **The exit-status order.** `TestExitCodeFirstMatchingRowWins`
  (`internal/cli/exit_test.go`) joins an error of every two exit-status rows,
  in both orders, and wants the lower status, so a reordered `exitTable`
  fails.
- **The token goldens.** `TestTokenGoldenSystemdRecovery`
  (`pkg/luks2/testdata/tokens/systemd-recovery.json`) and
  `TestTokenGoldenSystemdFIDO2`
  (`pkg/keyprovider/testdata/tokens/systemd-fido2.json`) build each token
  this library writes from fixed inputs and encode it the way the header
  writer does; the JSON must match byte for byte. `make api-diff` runs both.

  For the command gate and the goldens alike, `make api-baseline` records a
  deliberate change: it reruns the tests with `LUKS2_SURFACE_UPDATE=1`, which
  rewrites the listing and every golden from the tree. Commit the diff with
  the change, under the same rule as an API listing diff.
- **The comparison with the last release.** The guards above hold the code to
  the files in the tree. `test/tools/surfacecompat`, the last step of
  `make api-diff`, holds those files to what the last release had, so
  `make api-baseline` accepts no break. It reads two files beside this page and
  needs no tag and no network:

  - `approved-breaks.json`: while `frozen` is `false`, as today, nothing is
    compared with a release. It becomes `true` with the platform's production
    release of version 1, on the project owner's word. `breaks` holds the
    [approved breaks](#approved-breaks).
  - `released.json`: the release it records (`release`), the lines of each
    listing (`listings`; an API line without its file column) and the SHA-256
    of each golden and release volume (`goldens`, as the lines `sha256sum`
    writes). A frozen tree without it fails, and so does one whose record is
    not of the newest version section of `CHANGELOG.md`: a record written
    between releases would hide the breaks made since the last one. Without a
    `CHANGELOG.md` that version is not checked. `make changelog-assemble`
    writes the record; an automatic alpha does not. The `v1.0.3-rc.1` record holds
    the listings, goldens and volumes of the tree at the time the record was
    added, as that release had no listings.

  | Surface file | A break | Not a break |
  |---|---|---|
  | `test/tools/apidump/surface/*.tsv` | a line gone or changed; an `ifacemethods` line that gains a name, because an implementation outside the module no longer satisfies the interface | an added line or file; a `fields` line that only gains names; a declaration moved to another file |
  | `internal/cli/testdata/surface/luks2-cli.tsv` | a line gone or changed | an added line |
  | the other goldens there, except `text-*.golden` | rewritten or removed | an added file |
  | `pkg/*/testdata/tokens/`, `pkg/*/testdata/releases/` | rewritten or removed | an added file |

  The `text-*.golden` files are text for people and are not compared. Each
  break is one line that names the file and the change:
  `test/tools/apidump/surface/luks2.tsv: removed: func Open`, `changed:
  <old line> => <new line>`, or `rewritten: sha256 <old> => <new>`. It fails
  the build unless an approved break names it.
- **The two-way interop matrix.** `test/integration/interop/compatmatrix_test.go`
  (`TestCompatMatrix`, `TestCompatCryptsetupFormats`,
  `TestCompatLibraryFormats`) formats volumes with each tool and opens and
  changes them with the other (see
  [cryptsetup-interop](../cryptsetup-interop/architecture.md)). It runs in the
  integration container.
- **Golden volumes from earlier releases.** `pkg/luks2/testdata/releases/`
  holds, per volume, `<name>.img.gz.b64` (the volume, gzip then base64, so
  the tree carries no binary) and `<name>.json` (the binary-header fields and
  the JSON metadata exactly as that release wrote them, the commit it was
  written from and, from `v1.0.19-alpha` on, that commit's `VERSION`). The
  release's own code wrote each one: `test/tools/releaseimage/main.go` formats
  a 17 MiB file volume (aes-xts-plain64) and zeroes the unused keyslots area
  so the image compresses. A release has up to two volumes:

  - `<tag>`: PBKDF2-SHA256, so it opens in FIPS mode, with two passphrase
    keyslots and a `systemd-recovery` token;
  - `<tag>-argon2id`: Argon2id, the default outside FIPS mode, at the lowest
    memory cost the package writes (64 MiB), with one passphrase keyslot and
    no token.

  `TestReleaseImageOpens` opens each image, compares the header with the
  sidecar (identity, sequence id, keyslots, digests, segments, token types and
  the whole JSON metadata) and unlocks every keyslot the sidecar lists, which
  verifies the recovered volume key against the digest. Covered:
  `v1.0.19-alpha` (the baseline, both volumes), and `v1.0.8-alpha`,
  `v1.0.3-rc.1` and `v1.0.3-alpha` (PBKDF2 only). The alphas in between are
  not covered. `TestReleaseImageBaselineIsListedInFull` fails when the
  baseline lacks a volume, when a listed file is missing and when a file
  belongs to no entry; no entry can be skipped.
- **The upgrade from the previous release.** `TestUpgradeFromPreviousRelease`
  takes both volumes of the baseline (the first entry of `releaseImages`),
  rewrites each with the current code (`AddKeyslot` with the volume's own KDF,
  then `SetToken`), reopens it and requires both header copies to agree, the
  sequence id to have moved on, every JSON member the release wrote to keep
  its value (only the digest's keyslot list may grow) and the old and new
  keyslots to unlock.
- **The baseline rule.** The baseline moves when what this library writes
  changes, not on every tag. A change to the written header is recorded in the
  pull request that makes it. Before the next release cut by hand, the
  baseline moves to a released tag that contains the recorded changes, and the
  record is emptied.

  `TestReleaseImageBaselineWriter` checks it. It formats a fresh volume per
  KDF with the generator's calls and compares the header with the baseline's
  sidecar in both directions, leaving out only what differs per volume (the
  UUID, the salts, and the digest's value and calibrated iteration count).
  The record is `writtenSinceBaseline` in `pkg/luks2/releaseimage_test.go`: a
  KDF and a JSON path, with a one-line reason. The test fails on a difference
  that is not recorded, on a record that no longer differs, and on any record
  once `VERSION` is not the baseline's. `VERSION` changes only in a release
  cut by hand, so an ordinary merge stays green and such a release cannot
  leave a record behind.

  These tests run in `go test ./...`, in the FIPS job and in `make api-diff`,
  with no root and no device.

  To move the baseline:

  1. Run `make release-images TAG=<tag>` (add `REV=<commit>` when the tag is
     not in the clone). The target checks the tag out in a temporary worktree,
     copies the generator in and runs it there offline; when the release's
     `go.mod` names a module version the cache lacks, it requires this tree's
     direct-dependency versions inside the worktree only. It writes both
     volumes and moves them into place once both are complete.
  2. Put the tag first in `releaseImages`, with `argon2id: true`.
  3. Empty `writtenSinceBaseline`.
  4. Commit the four files with the test change. The older images stay.

  The two `v1.0.3` images were written from their release preparation
  commits, as the tags were not in the clone; the `v1.0.8-alpha` and
  `v1.0.19-alpha` images were written from the commits their tags point at
  (`source_rev` in each sidecar).

## Approved breaks

An entry of `breaks` in `approved-breaks.json` has six fields, all required:

| Field | What it holds |
|---|---|
| `surface` | the surface file, as the break names it: `test/tools/apidump/surface/luks2.tsv` |
| `change` | the change exactly as the tool prints it after the file's name: `removed: func Open` |
| `release` | the version that ships the break, as `CHANGELOG.md` heads its section: `1.1.0-rc.1` when the break first ships in that candidate |
| `reason` | why no compatible fix exists |
| `replacement` | what to use instead |
| `approval` | the reference of the approval |

The tool prints one line per break, and each needs its own entry: a removed
function is a `func` line and a `sig` line. An accepted break is printed with
its approval.

These fail the build:

- a break no entry names;
- an entry of `breaks` that names no break, in a tree that is not frozen too, so
  the list cannot be filled in advance;
- an entry with a missing, empty or unknown field, or one listed twice;
- an entry whose `surface` is not in `released.json`.

### At a release

`make changelog-assemble VERSION=<version>` runs
`surfacecompat release <version>`, which makes the same check and then:

1. writes `released.json` from the tree, as the record of that version;
2. moves every entry from `breaks` to `released`, because the difference it
   names ends with the new record;
3. prints one line per entry. They come first in the new section of
   `CHANGELOG.md`, under the heading `Changed — BREAKING: approved breaks of the
   public surfaces`, and give the surface, the change, the reason, what to use
   instead and the approval. `release.yml` publishes that section as the release
   notes.

The command writes nothing when the check fails, or when an entry's `release` is
another version: correct the entry first. With no entry the section holds the
changelog fragments alone.

`CHANGELOG.md` and the two files are committed together. `make release-alpha`,
`make release-candidate` and `make release` refuse to tag while `breaks` holds
an entry or the list cannot be read.
