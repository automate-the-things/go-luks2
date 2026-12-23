# go-luks2 specification

> **Status: NORMATIVE** · Owner: Software Department · Last verified: 2026-12-23 against fa84020
> Conflicts with this document are defects. Fix them here first.

A feature listed in SPEC.md, in any status, is never deleted: not its docs,
code or issues. Removing or re-scoping a feature needs an approved change to
SPEC.md.

## Purpose

go-luks2 is a pure Go library and command-line tool for LUKS2 disk encryption. It
formats, unlocks and manages LUKS2 volumes in process, without the cryptsetup
binary, and the volumes interoperate with cryptsetup in both directions.

- Layer: a Layer 0 library of the portfolio. go-xkms consumes it: its `luks`
  feature is the stack's single LUKS implementation, and go-trusted-platform
  reaches that through go-quicbaas's re-export.
- Embedded library: go-enclave, the locked-memory primitive, is the one
  portfolio project go-luks2 embeds, and it embeds it as a library.
- Inherited: go-enclave's locked-memory custody. Key material stays in
  go-enclave locked memory for its whole lifetime.
- Re-exported: credentials and keys cross the `pkg/luks2` and `pkg/keyprovider`
  API as go-enclave's own `enclave.ByteAccess`, unchanged and not renamed.
  go-enclave's functions, such as `enclave.HardenProcess`, are not
  re-exported: a consumer imports go-enclave to call them.

## Boundaries

go-luks2 is embedded in its consumer's process as a library and is never run
as a second product. It runs no cluster, engine, database or service of its
own, and adds no second store beside its consumer's. The only state it writes
is on the volume itself: the LUKS2 header, keyslots and tokens, in
cryptsetup's format.

go-luks2 owns:

- The LUKS2 on-disk format as cryptsetup defines it: header, JSON metadata,
  keyslots, tokens and the data segment description.
- Turning a credential into the volume key, and handing that key to dm-crypt
  through the kernel keyring.
- The device layer a volume needs: loop devices, filesystems on a mapping,
  crypto-erase and full-device sanitization.
- Custody of every key it handles, in go-enclave protected memory. Failing to
  obtain locked memory fails the operation; there is no heap fallback.

go-luks2 never:

- Runs the cryptsetup binary, or any external command, in the `pkg/luks2`
  core. The core is rootless and exec-free.
- Exposes a service transport: no REST, gRPC, QUIC, MCP or Unix-socket form.
  It is an embedded Go library and a CLI.
- Imports any portfolio module other than go-enclave.
- Defines an on-disk format of its own. A header it writes opens in
  cryptsetup, and a header cryptsetup writes opens here.
- Contains TPM, HSM or KMS code. Hardware-backed keys come in through
  `Volume.UnlockWithVolumeKey` or a `KeyProvider`.
- Opens or converts LUKS1, or activates a detached header.
- Replaces the volume key of an open volume before the `online-key-rotation`
  row ships: until then `Volume.Reencrypt` (`pkg/luks2/reencrypt_v2.go`)
  refuses an active volume and rotates the key of an inactive one only.
- Resizes or suspends a live mapping, benchmarks KDFs, rewrites a volume's
  UUID or label, or backs a header up to a file. A volume's owner runs those
  with cryptsetup on the same container.
- Logs. Errors are typed and returned.
- Runs anywhere but Linux.

## Features

Status is one of shipped, in progress, planned or future.

| Feature | Status | Requirements | Detail |
|---|---|---|---|
| volumes | shipped | Create, open, unlock, mount and close a LUKS2 container; the package layout along trust boundaries; key custody; the typed error model; the project-wide test strategy. Every `pkg/` export is named in a feature folder. See [architecture](volumes/architecture.md). | [docs/volumes/](volumes/) |
| keyslots | shipped | Up to 32 keyslots wrap one volume key under different credentials; credentials are added and revoked without re-encrypting data; PBKDF2 and Argon2 costs are inherited and floored; the last bound keyslot is never removed. See [architecture](keyslots/architecture.md). | [docs/keyslots/](keyslots/) |
| recovery-keys | shipped | Generate a random recovery credential from the library's CSPRNG, store it in an ordinary keyslot with its own KDF floor, and record it with a `systemd-recovery` token. See [architecture](recovery-keys/architecture.md). | [docs/recovery-keys/](recovery-keys/) |
| tokens | shipped | Read and write header token metadata in slots 0–31 with no key material; produce credentials from outside the process through `KeyProvider` (helper commands, FIDO2). See [architecture](tokens/architecture.md). | [docs/tokens/](tokens/) |
| header | shipped | Read and write cryptsetup's binary header and JSON metadata, both copies; bound a header this library did not write (damaged or hostile) before spending CPU or locked memory on it; repair the primary copy from the secondary. The format is LUKS2 On-Disk Format 1.1.4: `integrity.key_size` is parsed and round-tripped, and a container declaring the `inline-hw-tags` requirement is preserved and refused whole with `ErrUnsupportedRequirement` for unlock, activation and every write. See [architecture](header/architecture.md). | [docs/header/](header/) |
| dm-crypt-activation | shipped | Turn an unlocked volume key into `/dev/mapper/<name>` by loading a dm-crypt table built from the header; roll back a failed activation; tear a mapping down. Lives in `pkg/dmcrypt` only. See [architecture](dm-crypt-activation/architecture.md). | [docs/dm-crypt-activation/](dm-crypt-activation/) |
| kernel-keyring | shipped | Hand the volume key to dm-crypt as a `logon` keyring reference, never inline in the table; a startup preflight proves the keyring works; a keyring that cannot hold the key fails the operation. See [architecture](kernel-keyring/architecture.md). | [docs/kernel-keyring/](kernel-keyring/) |
| loop-devices | shipped | Attach a regular file as a block device, find it by the backing file's device and inode, and detach it, refusing a device no longer backed by that file. See [architecture](loop-devices/architecture.md). | [docs/loop-devices/](loop-devices/) |
| filesystems | shipped | Make, check, repair, detect and inspect filesystems on a block device path, and mount and unmount them; independent of LUKS2. See [architecture](filesystems/architecture.md). | [docs/filesystems/](filesystems/) |
| wipe | shipped | Crypto-erase destroys the header copies and keyslots; full-device sanitization overwrites the device. They are two separate calls, not one call with a mode flag. See [architecture](wipe/architecture.md). | [docs/wipe/](wipe/) |
| fips | shipped | Run under the Go Cryptographic Module in FIPS 140-3 mode; refuse Argon2 and SHA-1 keyslots in FIPS mode and never write SHA-1; import an existing volume onto approved KDFs with `MigrateToFIPS`. See [architecture](fips/architecture.md). | [docs/fips/](fips/) |
| cryptsetup-interop | shipped | The format is cryptsetup's, and interop runs both ways; a stricter check never stops a cryptsetup-written volume from opening; the measured two-way interop matrix. See [architecture](cryptsetup-interop/architecture.md). | [docs/cryptsetup-interop/](cryptsetup-interop/) |
| release | in progress | Publish the project to its public mirror as the archive export of a signed, annotated release tag; the published tree carries no fleet value and no internal-only file; versions follow the [versioning policy](README.md#versioning-policy). The public release is a release candidate, published to the public mirror only (#533). See [Release criteria](#release-criteria). Row issue #533. | [docs/release/](release/) |
| integrity | shipped | Format and activate a LUKS2 volume with an authenticated segment, dm-crypt authenticated encryption over dm-integrity as cryptsetup writes it, so a modified sector fails to read instead of returning altered data; a sector replaced by an older authentic copy of itself is not detected by a per-sector tag, and the row's documentation states which modes detect what. The cipher and the integrity mode are parameters the caller selects among what the library supports, recorded in the header as cryptsetup records them; the default is AES-XTS (`aes-xts-plain64`) with HMAC-SHA-256 integrity tags, and FIPS mode admits only approved combinations. Algorithms are selected per the cryptographic agility contract (go-xkms `docs/crypto-agility/engineering.md`). The integrity key is held and handed to the kernel exactly as the volume key is. Interop with cryptsetup runs both ways. Row issue #597. | [docs/integrity/](integrity/) |
| online-key-rotation | in progress | Replace a volume's key while the volume stays open and mounted: data is re-encrypted in place under the new key, the operation resumes after an interruption or a crash with no data loss, and every keyslot ends bound to the new key. The same operation changes the cipher or the integrity mode, each a caller-selected parameter with the volume's current values as the default, so retiring an algorithm is a rotation and never a new volume. Algorithms are selected per the cryptographic agility contract (go-xkms `docs/crypto-agility/engineering.md`). The on-disk reencryption state is cryptsetup's, so either tool resumes what the other started. Row issue #598. | none |
| public-surface-stability | in progress | Every public surface is listed with its version: the exported API of `pkg/luks2`, `pkg/dmcrypt`, `pkg/keyprovider`, `pkg/loop`, `pkg/filesystem` and `pkg/wipe` (semantic versioning), the `luks2` command's verbs, flags and output, and the token types this library writes into a header. The on-disk format is cryptsetup's and is never versioned here. Until the platform's version 1 release-candidate freeze any surface may change with no compatibility or migration code. From the freeze: no removal or incompatible change within a major version, additive change only, a deprecation period stated in the release notes, and an upgrade from the previous release tested in CI. Guards, each failing the build on an incompatible change: the exported-API gate (`make api-diff`, today over `pkg/luks2`, extended to every public package), the two-way cryptsetup interop matrix, and golden headers written by earlier releases that the current code opens. Row issue #599. | [docs/public-surface-stability/](public-surface-stability/) |
| keyslot-parameters | shipped | The keyslot-area cipher and key size and the FIPS-migration digest are format parameters (defaults `aes-xts-plain64`/512 and PBKDF2-SHA-256), written to and read from the LUKS2 header as cryptsetup does. Acceptance: a volume formatted with `--keyslot-cipher aes-cbc-essiv:sha256` by cryptsetup opens, and one formatted by go-luks2 with a non-default keyslot cipher opens with cryptsetup. Row issue #606. | [docs/keyslot-parameters/](keyslot-parameters/) |
| sbom | planned | Every release publishes a signed CycloneDX JSON SBOM for each artifact it ships, attached to the GitHub release; every PR checks the licences of all resolved dependencies against `docs/licence-allowlist` (MIT, BSD-2-Clause, BSD-3-Clause, Apache-2.0, ISC, MPL-2.0 file-level, plus owner-approved exceptions with reason), and a licence off the list fails the PR. Row issue #633. | none |
| docs-match-main | planned | The SPEC statuses, every docs/<feature>/ folder, the README, the API and SDK reference and the operator guides describe what main does today (#652) | none |
| maintenance | standing | Dependency updates (Dependabot and manual) and CI-configuration changes (`ci.yml` template adoptions, workflow fixes) are worked on `row/564-maintenance` and land as pull requests from that branch, so no such change sits on a branch outside a row. The row stays open and carries no dev-complete milestone, so it never gates a release. [#564](../../issues/564). | none |

## Interfaces

- SDK: [`pkg/luks2`](volumes/api.md), the rootless, exec-free core.
- SDK: [`pkg/dmcrypt`](dm-crypt-activation/api.md), activation and the [kernel keyring](kernel-keyring/api.md).
- SDK: [`pkg/keyprovider`](tokens/api.md), credential providers that exec a helper.
- SDK: [`pkg/loop`](loop-devices/api.md), loop devices.
- SDK: [`pkg/filesystem`](filesystems/api.md), filesystems.
- SDK: [`pkg/wipe`](wipe/api.md), full-device sanitization.
- CLI: [`luks2`](volumes/cli.md) (`cmd/luks2`), with each feature folder's `cli.md`.
- API transport: none. See [Boundaries](#boundaries).

## Release criteria

The dev-complete milestone (M7) closes when every item in the first list
below is true. Until go-trusted-platform is dev complete too, only `-alpha`
tags are cut; an `-rc.N` is cut only if something needs one, and the
release-candidate tags already cut stay as they are. Release candidates,
staging and the release come after, in the second list. The public release is
a release candidate, `v1.0.3-rc.N`, not `v1.0.0`: there is no v1 of go-luks2
before go-trusted-platform has its v1 (recorded on #533). It
is published once every item in both lists is true.

Dev complete:

- Every feature row in [Features](#features) is shipped, apart from release,
  whose publish steps are the second list, the standing maintenance row,
  which never gates a release, and public-surface-stability, which closes
  at the platform's version 1 freeze. Open: online-key-rotation, sbom and
  docs-match-main.
- Every seam row that a consumer's SPEC names on go-luks2 is shipped on
  go-luks2's side: the API, named here, and its tests. Today that is go-xkms's
  `luks` feature row, the direct consumer, and go-trusted-platform's `luks`
  release criterion "a real backend on go-luks2; FIPS activation restrictions
  hold", met through go-xkms. go-luks2 ships each part in
  `pkg/luks2` unless named otherwise: add a passphrase (`Volume.AddKeyslot`);
  bind FIDO2 or the TPM by enrolling a credential provider (`Volume.Enroll`,
  `Volume.UnlockWithProvider`, with `keyprovider.NewFIDO2`, or
  `keyprovider.NewCommand` or the consumer's own `KeyProvider` for the TPM);
  cut a recovery key (`NewRecoveryKey`, `Volume.AddRecoveryKey`); retire a
  slot (`Volume.RemoveKeyslot`); rotate a passphrase (`Volume.ChangeKeyslot`);
  the FIPS keyslot policy (Argon2 is refused in FIPS mode, and
  `Volume.MigrateToFIPS` imports a volume onto approved KDFs); and the FIPS
  activation restrictions: in a FIPS process `Volume.Unlock` refuses a volume
  whose keyslots or digests FIPS mode cannot run, so no key reaches
  `dmcrypt.Activate`. Done. Consuming them is go-xkms's and
  go-trusted-platform's own rows, in those repositories.
- CI and the FIPS gate are green on `main`. Done.
- CI conforms to the CI standard (`ci-standard.md`): build, unit tests,
  integration tests, security scans and a latest-version check, all in the
  project's devcontainer image. Done.
- Releases are signed: the release target writes the version commit and an
  annotated tag through the agent's signing identity, and fails closed
  without it. Done.
- Every document carries its status banner and `Last verified:` stamp. Open:
  `docs/keyslot-parameters/api.md`, `docs/plans/533.md` and
  `docs/plans/598.md` carry neither.
- `docs/SPEC.md` and `ROADMAP.md` are present and agree. Done.
- go-enclave is pinned at a released tag, never a pseudo-version: an
  `-alpha` tag while only `-alpha` tags are cut. Done.
- The internal-only files are excluded from the archive export, and the
  releasability gate passes on that export. Done.

After dev complete, once go-trusted-platform is dev complete:

- The API is stable: the `pkg/` exports named in the feature folders do not
  change before the published release candidate. Nothing is frozen before
  the release candidate. Open.

- A release candidate is tagged and checked from a consumer's point of view
  after the tag exists. Open.
- go-enclave has a final release, pinned here before the release candidate
  is published. Open, outside this repository.
- The joint staging run on the release candidate has passed, and its pass is
  recorded on #533. Open.
- The publish to the public mirror is approved, with the
  public version: the release candidate, published only to the public
  mirror. Done, recorded on #533.
