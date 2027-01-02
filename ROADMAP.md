# go-luks2 roadmap

> **Status: REFERENCE** · Last verified: 2026-12-27 against 0d118cf
> Changes are proposed by docs-only PR. [docs/SPEC.md](docs/SPEC.md) is normative: every line here names one of its features, and where the two disagree, SPEC.md wins.

## Mission

go-luks2 is the portfolio's Layer 0 LUKS2 disk encryption library and CLI: it creates, opens and manages LUKS2 volumes interoperably with the cryptsetup userspace tools.
It embeds go-enclave and inherits its locked-memory custody: key material stays in go-enclave locked memory for its whole lifetime, and credentials and keys cross its API as go-enclave's own `enclave.ByteAccess`.
It runs embedded in its consumer's process, never as a second product, with no store, cluster, engine or service of its own; it writes only the LUKS2 header, keyslots and tokens on the volume. Purpose and boundaries: [SPEC.md](docs/SPEC.md#purpose).

## Milestones

- [Dev complete (M7)](../../milestone/1) — closes when every item of the dev-complete list in the [SPEC.md release criteria](docs/SPEC.md#release-criteria) is true. Still open: the **online-key-rotation**, **sbom** and **docs-match-main** features. Until go-trusted-platform is dev complete too, only `-alpha` tags are cut, unless something needs a release candidate.

## Complete

Shipped features, each with a release that contains it or the issue that shipped it.

- **volumes** — create, open, unlock, mount and close LUKS2 volumes in process — [v1.0.3-rc.1](CHANGELOG.md)
- **keyslots** — up to 32 credentials for one volume, added and revoked without re-encrypting data — [v1.0.3-rc.1](CHANGELOG.md)
- **recovery-keys** — generated recovery credentials in an ordinary keyslot — [v1.0.3-rc.1](CHANGELOG.md)
- **tokens** — header token metadata, and credentials from helper commands and FIDO2 — [v1.0.3-rc.1](CHANGELOG.md)
- **header** — cryptsetup's header read, written, bounded and repaired, per LUKS2 On-Disk Format 1.1.4 — [v1.0.3-rc.1](CHANGELOG.md)
- **dm-crypt-activation** — an unlocked volume mapped at `/dev/mapper/<name>`, with rollback and teardown — [v1.0.3-rc.1](CHANGELOG.md)
- **kernel-keyring** — the volume key handed to dm-crypt by keyring reference, never inline — [v1.0.3-rc.1](CHANGELOG.md)
- **loop-devices** — regular files attached and detached as block devices — [v1.0.3-rc.1](CHANGELOG.md)
- **filesystems** — filesystems made, checked, detected, mounted and unmounted — [v1.0.3-rc.1](CHANGELOG.md)
- **wipe** — crypto-erase, and full-device sanitization — [v1.0.3-rc.1](CHANGELOG.md)
- **fips** — FIPS 140-3 mode, and import of existing volumes onto approved KDFs — [v1.0.3-rc.1](CHANGELOG.md)
- **cryptsetup-interop** — volumes open both ways, held by a measured interop matrix — [v1.0.3-rc.1](CHANGELOG.md)
- **integrity** — authenticated volumes over dm-integrity: a modified sector fails to read — [#597](../../issues/597)
- **keyslot-parameters** — keyslot cipher, key size and digest as LUKS2 format parameters — [#606](../../issues/606)

## Now

- **online-key-rotation** — replace a volume key in place while the volume stays open, resumable, interoperable with cryptsetup; an inactive volume can be rotated today, through the library only — [#598](../../issues/598) — in progress
- **docs-match-main** — the SPEC statuses, feature folders, README, API and SDK reference and operator guides describe what main does today — [#652](../../issues/652) — in progress
- **public-surface-stability** — exported API, CLI and token types listed with versions, and guarded by the API gate, the interop matrix and golden headers; additive-only from the platform's production release of version 1, which closes the feature; an approved break is an entry in one list, and the release notes name each one — [docs/public-surface-stability/](docs/public-surface-stability/), [#599](../../issues/599), [#838](../../issues/838) — in progress
- **release** — the release candidate `v1.1.0-rc.N`, published only in the project's own public repository, as the GitHub release of its signed, annotated tag (no `v1.1.0` before go-trusted-platform's v1) — [#533](../../issues/533) — in progress; blocked by the release candidate of go-enclave, go-trusted-platform dev complete, the joint staging run on the candidate and the approval of the publish in this repository
- **maintenance** — dependency updates and CI configuration, landed from `row/564-maintenance` — [#564](../../issues/564) — in progress; always open, has no milestone and never gates a release

## Next

- **sbom** — a signed CycloneDX SBOM per released artifact and a license check on every PR; the license check runs on every PR today, the SBOMs remain — [#633](../../issues/633) — in progress

## Later

No planned feature. SPEC.md lists none.

## Future

No future feature. SPEC.md lists none.

## Dependencies

- Up: `github.com/jeremyhahn/go-enclave` at the `-alpha` tag pinned in [go.mod](go.mod) (locked-memory primitive, the only in-house module), for **volumes** key custody. It moves to go-enclave's release candidate before this project's candidate is tagged ([#533](../../issues/533)).
- Down: go-xkms (its `luks` feature, the stack's single LUKS implementation), go-xkey, go-blockstore and go-trusted-platform, which import it directly and use **volumes**.
- Standards watch: LUKS2 On-Disk Format Specification (work in progress), pinned at version 1.1.4 (LUKS2-docs commit `a81aa2fe`), implemented by `internal/header` and `pkg/luks2` ([docs/reference/](docs/reference/README.md)).
