### Changed

- **public-surface-stability**: Every sentinel error's text now starts with its package prefix, `filesystem: ` in `pkg/filesystem` and `luks2: ` for the header, KDF, device-mapper and FIPS import errors, and a wrapped cause no longer repeats a prefix the message already shows. `errors.Is` is unchanged; update code that compares the text. ([#698](../../issues/698))
- **public-surface-stability**: `luks2.ErrUnsupported` now reads `luks2: not supported`, so a refused cipher, checksum, integrity type, key size or FIPS choice no longer blames the page cache. An error for a device that cannot be read past the page cache still says so and names the device; `errors.Is` is unchanged. ([#652](../../issues/652))

### Added

- **public-surface-stability**: The documentation lists every `pkg/` package, `luks2` verb and token type with its version, and the stability rule that applies from the platform's version 1 freeze. ([#599](../../issues/599))
- **public-surface-stability**: Volumes written by `v1.0.3-alpha`, `v1.0.3-rc.1`, `v1.0.8-alpha` and `v1.0.19-alpha` are tested to open with the current code. The newest are also tested to take a new keyslot and a token without losing what the older release wrote. ([#599](../../issues/599))
