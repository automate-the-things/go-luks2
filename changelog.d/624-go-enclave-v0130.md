### Changed

- **go-luks2 requires go-enclave v0.13.0-alpha, up from v0.12.0-alpha (#624).**
  It picks up go-enclave's fixes to sealing (a nil context no longer panics,
  an empty source is refused) and to locked-memory release accounting. There
  is no API change for go-luks2's callers.
