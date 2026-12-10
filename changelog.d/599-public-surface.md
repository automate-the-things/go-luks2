### Added

- **Every public surface is listed with its version, and the exported-API gate covers every `pkg/` package (#599).**
  `docs/public-surface-stability/architecture.md` lists the six `pkg/`
  packages, the `luks2` verbs and the token types this library writes, with
  the stability rule that applies from the platform's version 1 freeze.
  `make api-diff` now also checks each of `pkg/luks2`, `pkg/dmcrypt`,
  `pkg/keyprovider`, `pkg/loop`, `pkg/filesystem` and `pkg/wipe` against its
  listing in `test/tools/apidump/surface/`: a removed export fails the build,
  and an addition fails until `make api-baseline` records it.
