### Added

- **The upgrade test starts from `v1.0.8-alpha` (#599).**
  `pkg/luks2/testdata/releases/` now also carries a golden volume written by
  `v1.0.8-alpha` with that release's own code. It is the newest covered
  release, so `TestUpgradeFromPreviousRelease` rewrites it with the current
  code; `v1.0.3-rc.1` and `v1.0.3-alpha` are still opened and unlocked.
