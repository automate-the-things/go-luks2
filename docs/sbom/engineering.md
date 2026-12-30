# SBOM and license check — engineering

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 71a0509f
> Conflicts with this document are defects. Fix them here first.

This document covers the license check and the SBOM writer. Releases do not
attach SBOMs yet: `make sbom` exists, and no release workflow runs it.

## Where the code is

| Concern | File |
|---|---|
| Module listing, classification, result | `test/tools/licencecheck/main.go` |
| Allowlist and exception parsing | `test/tools/licencecheck/allowlist.go` |
| Failure reasons | `test/tools/licencecheck/errors.go` |
| Allowed licenses and exceptions | `docs/licence-allowlist` |
| SBOM of a binary or of the module | `test/tools/sbomgen/main.go` |
| CycloneDX document, serial number, package URLs | `test/tools/sbomgen/cyclonedx.go` |
| Reasons no SBOM is written | `test/tools/sbomgen/errors.go` |
| Targets `licence-check`, `lint-gates`, `sbom` | `Makefile` |
| Tests | `test/tools/licencecheck/main_test.go`, `test/tools/sbomgen/main_test.go`, `test/makefile/sbom_test.go` |

## When the license check runs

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

A module's failure names the module, its version and the license id, or `none`
when no license was recognized. `ErrAllowlistSyntax` and `ErrStaleException`
name the allowlist's file and line instead. A syntax error stops the check
before it reads any module; every other failure in the table is collected, and
one run prints them all.

| Error | Cause |
|---|---|
| `ErrLicenceNotAllowed` | A license found is not on the list and no exception admits it. A file with two licenses needs both allowed. |
| `ErrNoLicenceFile` | The module root holds no license file. |
| `ErrLowCoverage` | Less than 75% (`minCoverage`) of a license file's words are recognized. |
| `ErrSourceMissing` | The source is not in the module cache and `go mod download` cannot fetch it, or it cannot be read. |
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

## Writing SBOMs

```sh
make sbom SBOM_VERSION=v1.2.3 SBOM_DIR=out \
  SBOM_BINARIES="luks-v1.2.3-linux-amd64 luks-v1.2.3-linux-arm64"
```

| Variable | Meaning |
|---|---|
| `SBOM_VERSION` | The release tag. Required. |
| `SBOM_BINARIES` | The binaries to describe, separated by spaces. None gives the module SBOM alone. |
| `SBOM_DIR` | Where the files go. It is created when missing; the default is the current directory. |

The target writes `<binary>.cdx.json` for each binary and
`luks-<tag>-module.cdx.json` for the module, in CycloneDX 1.6 JSON.

| | Binary | Module |
|---|---|---|
| Subject | The file, with its SHA-256 and the tag | The module at the tag |
| Components from | The build information in the file | `go list -m -json all` |
| Components | The main module, every module linked in, and the standard library (`std`) at the build's Go version | Every module of the graph but the main one, those not built from included |
| `dependencies` | The file on every component | The module on its direct dependencies |

- The main module of a binary carries the version the build recorded. A build
  that recorded none (`-buildvcs=false`) gets the tag.
- A module replaced by another module is listed as the replacement. One
  replaced by a directory is listed without a version.
- A package URL is `pkg:golang/<module path>@<version>`, the path in lower case
  and each part percent-encoded. The standard library's has the Go version
  without its `go` prefix. A binary, as the subject, has no package URL.
- Neither source says which dependency needs which. A component without a
  `dependencies` entry has unknown dependencies, as CycloneDX defines it.
- The output has no timestamp, and the serial number is a UUID derived from
  the content, so the same input gives the same bytes. It is a version 8 UUID
  over SHA-256: version 5 needs SHA-1, which FIPS mode refuses.

The target never changes `go.mod` or `go.sum`: every go command it runs has
`-mod=readonly`, which overrides a `-mod=mod` in `GOFLAGS`.

A failure stops the target; files already written for earlier artifacts stay.
Each failure below writes no file for its artifact.

| Error | Cause |
|---|---|
| `ErrNoVersion` | No version was given. `make sbom` refuses this itself, before it runs the tool. |
| `ErrNoBuildInfo` | The file holds no Go build information. |
| `ErrOtherModule` | The binary's main module is not this one. |
| `ErrModuleList` | The go command listed no main module, or more than one. |
