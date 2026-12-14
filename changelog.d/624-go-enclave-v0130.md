### Changed

- **go-luks2 requires go-enclave v0.13.0-alpha, up from v0.12.0-alpha (#624).**
  It picks up go-enclave's fixes to sealing (a nil context no longer panics,
  an empty source is refused) and to locked-memory release accounting. There
  is no API change for go-luks2's callers.
- **Go toolchain 1.27.5 for GO-2026-7038 (#624).** govulncheck reports
  GO-2026-7038 (encoding/json) and three other standard-library
  vulnerabilities in go1.27.4, fixed in go1.27.5. The `go` directive in
  go.mod, which binds the Makefile's GOTOOLCHAIN, moves to 1.27.5, with the
  CLI image's build stage and the README.
