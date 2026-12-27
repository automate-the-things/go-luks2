# SBOM and license check — engineering

> **Status: NORMATIVE** · Last verified: 2026-12-26 against bbacdcba
> Conflicts with this document are defects. Fix them here first.

This document covers the license check, the part of the feature that exists.

## Where the code is

| Concern | File |
|---|---|
| Module listing, classification, result | `test/tools/licencecheck/main.go` |
| Allowlist and exception parsing | `test/tools/licencecheck/allowlist.go` |
| Failure reasons | `test/tools/licencecheck/errors.go` |
| Allowed licenses and exceptions | `docs/licence-allowlist` |
| Targets `licence-check`, `lint-gates` | `Makefile` |

## When it runs

- `make licence-check` runs it alone; `make ci` includes it.
- `make lint-gates` runs it, and CI's Lint job runs that target in the
  toolchain image on every non-draft pull request. CI Gate needs Lint.

The check needs no network once the modules are cached. The toolchain image
has none at run time, so its build downloads every module `go.sum` holds a
source hash for and lists the module graph once, which caches the version
record `go list -m -json all` reads for each module
(`build/docker/devcontainer/Dockerfile`).

## What is checked

Every module `go list -m all` prints, less the main module, whose source the
go command accepts for this module: `go.sum` holds its source hash, or a
`replace` names a directory. A module in the graph by name only has no source
hash, and nothing builds from it. The check prints it as
`not fetched, not checked` and does not fail; once `go.sum` gains its hash, it
is checked. The Go standard library is no module and is not checked.

In each module the check reads the root files whose names start with
`LICENSE`, `LICENCE`, `COPYING` or `UNLICENSE`, in capitals, and classifies
each with `github.com/google/licensecheck`. A notice counts as the license it
names: the short Apache-2.0 notice is Apache-2.0.

## What fails

Each failure names the module, its version and the license id, or `none` when
no license was recognized.

| Error | Cause |
|---|---|
| `ErrLicenceNotAllowed` | A license found is not on the list and no exception admits it. A file with two licenses needs both allowed. |
| `ErrNoLicenceFile` | The module root holds no license file. |
| `ErrLowCoverage` | Less than 75% (`minCoverage`) of a license file's words are recognized. |
| `ErrSourceMissing` | The source is not in the module cache and `go mod download` cannot fetch it. |
| `ErrAllowlistSyntax` | An allowlist line cannot be read, or an exception lacks a field. |
| `ErrStaleException` | An exception matches no checked module and license. |

An exception admits a license id only. It does not admit a missing license
file or low coverage.

## Exceptions

One line in `docs/licence-allowlist`:

```text
<module> | <SPDX id> | <where linked> | <reason> | <approval>
```

All five fields are required. `<approval>` is the issue or pull request where
the maintainer approved it. An exception holds for one module, at any version,
and one license. Remove it with the dependency: a stale one fails the check.

## When a new dependency fails

Do not lower `minCoverage`, add a license to the list or add an exception
without the maintainer's approval. Use another module, or ask with the module,
version, id and coverage the check printed.
