# go-luks2 roadmap

> **Status: REFERENCE** · Owner: Software Department · Last verified: 2026-12-23 against 933bde2
> Changes are proposed by docs-only PR. [docs/SPEC.md](docs/SPEC.md) is normative: every line here names one of its features, and where the two disagree, SPEC.md wins.

## Mission

go-luks2 is the Layer 0 LUKS2 disk encryption library and CLI of the portfolio.
It creates, opens and manages LUKS2 volumes interoperably with the cryptsetup userspace tools.
It embeds go-enclave as a library and inherits its locked-memory custody: key material stays in go-enclave locked memory for its whole lifetime, and credentials and keys cross its API as go-enclave's own `enclave.ByteAccess`.
It runs embedded in its consumer's process, never as a second product, and keeps no store, cluster, engine or service of its own; the only state it writes is the LUKS2 header, keyslots and tokens on the volume.
Purpose and boundaries are in [SPEC.md](docs/SPEC.md#purpose).

## Milestones

- [Dev complete (M7)](../../milestone/1) — Dev complete — Due: 2026-10-16. Closes when every item of the dev-complete list of the [SPEC.md release criteria](docs/SPEC.md#release-criteria) is true: every own feature row shipped apart from release, maintenance and public-surface-stability, every seam row that a consumer's SPEC names on go-luks2 (go-xkms's `luks` row, and go-trusted-platform's `luks` criterion met through go-xkms) shipped on go-luks2's side. SPEC marks each item Done or Open; the API is stable from the release candidate on, not at dev complete; `-alpha` tags only until go-trusted-platform is dev complete, and the release-candidate tags already cut stay.

## Complete

Shipped features, with the release or closing issues that shipped them.

- **volumes** — every `pkg/luks2` export documented and unprovided operations stated — [#316](../../issues/316) — done
- **volumes** — stale names, paths and keyring order corrected — [#317](../../issues/317) — done
- **volumes** — `ValidatePassphrase` returns one error shape — [#334](../../issues/334) — done
- **volumes** — every export gated against the feature docs — [#335](../../issues/335) — done
- **keyslots** — rejected alternatives recorded — [#319](../../issues/319) — done
- **keyslots** — `pkg/luks2` unit tests inside the CI time budget — [#326](../../issues/326) — done
- **recovery-keys** — rejected alternatives recorded — [#319](../../issues/319) — done
- **tokens** — exports documented — [#316](../../issues/316) — done
- **tokens** — rejected alternatives recorded — [#319](../../issues/319) — done
- **header** — exports documented and unprovided operations stated — [#316](../../issues/316) — done
- **header** — rejected alternatives recorded — [#319](../../issues/319) — done
- **header** — LUKS2 On-Disk Format 1.1.4: `integrity.key_size` parsed and round-tripped; `inline-hw-tags` preserved and refused with `ErrUnsupportedRequirement` for unlock, activation and every write — [#385](../../issues/385) — done
- **dm-crypt-activation** — specified — [#312](../../issues/312) — done
- **kernel-keyring** — specified — [#313](../../issues/313) — done
- **kernel-keyring** — the keyring-unavailable remedy names `dmcrypt.CheckKeyring` — [#324](../../issues/324) — done
- **loop-devices** — specified — [#315](../../issues/315) — done
- **filesystems** — specified — [#314](../../issues/314) — done
- **wipe** — rejected alternatives recorded — [#319](../../issues/319) — done
- **fips** — nightly FIPS gate green — [#308](../../issues/308) — done
- **fips** — exports documented — [#316](../../issues/316) — done
- **fips** — stale names, paths and keyring order corrected — [#317](../../issues/317) — done
- **cryptsetup-interop** — rejected alternatives recorded — [#319](../../issues/319) — done
- **integrity** — authenticated LUKS2 segments (dm-crypt authenticated encryption over dm-integrity), interoperable with cryptsetup — [#597](../../issues/597) — done
- **keyslot-parameters** — keyslot cipher and digest as LUKS2 format parameters — [docs/keyslot-parameters/](docs/keyslot-parameters/), [#606](../../issues/606) — done
- **release** — signed releases; banners and stamps on every doc; the roadmap names the feature folder behind every item; the monolithic design record migrated into the feature folders and retired — [#290](../../issues/290), [#294](../../issues/294), [#330](../../issues/330), [#331](../../issues/331), row [#533](../../issues/533) — done

## Now

- **maintenance** — standing maintenance row: dependency updates and CI configuration land as pull requests from `row/564-maintenance` — [#564](../../issues/564) — in progress; worked all the time, no milestone, never gates a release
- **release** — public release readiness — [#533](../../issues/533) — blocked: go-enclave final release; go-trusted-platform dev complete; the joint staging run on the release candidate (publish approved and public version chosen, recorded on [#533](../../issues/533))
- **online-key-rotation** — replace a volume key in place while the volume stays open, resumable, interoperable with cryptsetup — [#598](../../issues/598) — in progress
- **public-surface-stability** — exported API, CLI and token types listed with versions; additive-only from the platform's version 1 freeze; guarded by the API gate, the interop matrix and golden headers — [docs/public-surface-stability/](docs/public-surface-stability/), [#599](../../issues/599) — in progress
- **docs-match-main** — the SPEC statuses, feature folders, README, API and SDK reference and operator guides describe what main does today — [#652](../../issues/652) — in progress

## Next

- **release** — the release candidate `v1.0.3-rc.N`, published to the public mirror only (no `v1.0.0` before go-trusted-platform's v1), cut after [M7](../../milestone/1) — [#533](../../issues/533) — blocked: go-enclave final release; go-trusted-platform dev complete; the joint staging run on the release candidate

## Later

- **sbom** — a signed CycloneDX SBOM per released artifact and a licence check on every PR — [#633](../../issues/633) — planned

## Future

No future feature. SPEC.md lists none.

## Dependencies

- Up: `github.com/jeremyhahn/go-enclave` at the `-alpha` tag pinned in [go.mod](go.mod) (locked-memory primitive, the only in-house module), for **volumes** key custody. It needs a final release before the release candidate is published ([#533](../../issues/533)).
- Down: go-xkms (its `luks` feature, the stack's single LUKS implementation), which uses **volumes**; go-trusted-platform reaches it through go-quicbaas's re-export.
- Standards watch: LUKS2 On-Disk Format Specification (work in progress), pinned at version 1.1.4 (LUKS2-docs commit `a81aa2fe`), implemented by `internal/header` and `pkg/luks2` ([docs/reference/](docs/reference/README.md)).
