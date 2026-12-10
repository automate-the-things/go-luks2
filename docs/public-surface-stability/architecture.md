# Public-surface stability — Architecture

> **Status: NORMATIVE** · Last verified: 2026-12-10 against 69c3e0c
> Conflicts with this document are defects. Fix them here first.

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
| `github.com/jeremyhahn/go-luks2/pkg/luks2` | The library: format, open, unlock, keyslots, tokens, recovery keys, headers, activation | [volumes](../volumes/), [keyslots](../keyslots/), [tokens](../tokens/), [recovery-keys](../recovery-keys/), [header](../header/) | `test/tools/apidump/surface/luks2.tsv` |
| `github.com/jeremyhahn/go-luks2/pkg/dmcrypt` | The dm-crypt mapping: table, activation, teardown | [dm-crypt-activation](../dm-crypt-activation/) | `test/tools/apidump/surface/dmcrypt.tsv` |
| `github.com/jeremyhahn/go-luks2/pkg/keyprovider` | Key providers whose credential comes from outside the process: a helper command, FIDO2 through the libfido2 helpers | [tokens](../tokens/) | `test/tools/apidump/surface/keyprovider.tsv` |
| `github.com/jeremyhahn/go-luks2/pkg/loop` | Loop devices: attach a file as a block device, detach | [loop-devices](../loop-devices/) | `test/tools/apidump/surface/loop.tsv` |
| `github.com/jeremyhahn/go-luks2/pkg/filesystem` | Make, check, repair, detect, mount and unmount filesystems | [filesystems](../filesystems/) | `test/tools/apidump/surface/filesystem.tsv` |
| `github.com/jeremyhahn/go-luks2/pkg/wipe` | Crypto-erase and full-device sanitization | [wipe](../wipe/) | `test/tools/apidump/surface/wipe.tsv` |

Each listing is the package's exported API, one declaration per line, in the
format `apidump dump` writes: kind, name, declaring file. Struct fields and
interface methods are recorded with their type (`fields Params{...}`), so a
removed field or method is a removed line. Nothing under `internal/` or
`cmd/` is a Go surface.

## The `luks2` command

Every verb the command registers (`internal/cli.RegisteredVerbs`), with the
feature page that holds its flags and output. The flags and output are
documented there, once, not copied here.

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
[volumes/cli.md](../volumes/cli.md#exit-status); the FIPS-mode behaviour of
the verbs is in [fips/cli.md](../fips/cli.md).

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

**Until the platform's version 1 release-candidate freeze**, any surface above
may change with no compatibility or migration code: no shims, no deprecated
aliases, no upgrade path. The cleanest API wins.

**From the freeze:**

- no removal or incompatible change within a major version;
- additive change only (a new export, verb, flag or token type);
- a deprecation period, stated in the release notes, before anything is
  removed, and the removal waits for a new major version;
- an upgrade from the previous release tested in CI.

What counts as incompatible is the list in the [versioning
policy](../README.md#versioning-policy): a removed or renamed export, a
changed signature, a changed error a caller is documented to match, a refused
input that used to be accepted.

## Guards

Each guard fails the build on an incompatible change.

- **The exported-API gate.** `make api-diff` (part of `make ci`, and the
  "API-diff gate" step of CI) runs `apidump surface test/tools/apidump/surface ./pkg`:
  every package under `pkg/` must match its listing exactly. A listed line
  gone from the API fails as `removed (incompatible)`; an API line not listed
  fails as `added (record it: make api-baseline)`; a package without a listing,
  or a listing without a package, fails too. The unit test
  `TestSurfaceBaselinesMatchTheTree` runs the same check, so `go test ./...`
  holds it as well. The same target still checks the pre-1.0 `pkg/luks2`
  redesign dispositions (`test/tools/apidump/baseline/`).

  To record a deliberate change, run `make api-baseline`, which rewrites every
  listing from the tree, and commit the listing diff with the change: the
  reviewer sees each removed line as a removed line. Before the freeze a
  removal is allowed; after it, a removed line in a listing diff needs a new
  major version.
- **The two-way interop matrix.** `test/integration/interop/compatmatrix_test.go`
  (`TestCompatMatrix`, `TestCompatCryptsetupFormats`,
  `TestCompatLibraryFormats`) formats volumes with each tool and opens and
  changes them with the other (see
  [cryptsetup-interop](../cryptsetup-interop/architecture.md)). It runs in the
  integration container.
- **Not yet built** (the row stays `planned` until they are): golden headers
  written by earlier releases that the current code must open; a gate over
  the `luks2` verbs, flags and output; the upgrade-from-the-previous-release
  test.
