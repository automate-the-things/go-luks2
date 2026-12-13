### Changed

- **go-luks2 requires go-enclave v0.13.0-alpha, up from v0.12.0-alpha (#624).**
  It picks up go-enclave's fixes to sealing (a nil context no longer panics,
  an empty source is refused) and to locked-memory release accounting. There
  is no API change for go-luks2's callers.

### Security

- **Go toolchain 1.27.5 for GO-2026-7038 and three other standard-library
  vulnerabilities (#624).** govulncheck reports four vulnerabilities reachable
  from go-luks2 in the go1.27.4 standard library (among them GO-2026-7038,
  encoding/json), fixed in go1.27.5. Every Go version pin moves to 1.27.5:
  the `go` directive in `go.mod`, `GO_VERSION` in the release workflow, the
  CLI image `golang:` tag, the devcontainer `golang:` image tag and digest,
  and the README build requirement.
