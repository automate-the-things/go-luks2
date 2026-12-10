### Added

- **Every public surface is listed with its version, and the exported-API gate covers every `pkg/` package (#599).**
  `docs/public-surface-stability/architecture.md` lists the six `pkg/`
  packages, the `luks2` verbs and the token types this library writes, with
  the stability rule that applies from the platform's version 1 freeze.
  `make api-diff` now also checks each of `pkg/luks2`, `pkg/dmcrypt`,
  `pkg/keyprovider`, `pkg/loop`, `pkg/filesystem` and `pkg/wipe` against its
  listing in `test/tools/apidump/surface/`: a removed export fails the build,
  and an addition fails until `make api-baseline` records it.
- **The `luks2` command and the token JSON are gated too (#599).** `make api-diff`
  now checks every verb, flag (name, kind, default) and exit status of the
  `luks2` command against `internal/cli/testdata/surface/luks2-cli.tsv`, holds
  the machine-readable output (`token free`, `token count`, `token show`,
  `token export`, and the exit statuses of `token exists` and `isluks`) byte
  for byte, and compares the `systemd-recovery` and `systemd-fido2` tokens
  this library writes with golden JSON. `make api-baseline` records a
  deliberate change.
- **Volumes written by earlier releases are held open, and the upgrade is tested (#599).**
  `pkg/luks2/testdata/releases/` carries golden volumes written by
  `v1.0.3-rc.1` and `v1.0.3-alpha` with each release's own code; the current
  code must open them, match the header each release recorded and unlock
  their keyslots. A rewrite of the previous release's volume (a new keyslot
  and a token) must keep every header member that release wrote. `make
  release-images TAG=<tag>` adds the next release.
