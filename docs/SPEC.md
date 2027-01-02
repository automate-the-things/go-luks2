# go-luks2 specification

> **Status: NORMATIVE** · Owner: Software Department · Last verified: 2026-12-27 against 0d118cf
> Conflicts with this document are defects. Fix them here first.

A feature listed in SPEC.md, in any status, is never deleted: not its docs,
code or issues. Removing or re-scoping a feature needs an approved change to
SPEC.md.

## Purpose

go-luks2 is a pure Go library and command-line tool for LUKS2 disk encryption:
it formats, unlocks and manages volumes in process, without the cryptsetup
binary, and interoperates with cryptsetup both ways. A Layer 0 library, it is
imported directly by go-xkms, go-xkey, go-blockstore and go-trusted-platform;
it embeds one portfolio project, go-enclave, for locked-memory key custody.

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
- Custody of every key it handles, in go-enclave protected memory, for the
  key's whole lifetime. Failing to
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
  row ships: until then `Volume.Reencrypt` (`pkg/luks2/reencryptvolume.go`)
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
| volumes | shipped | Create, open, unlock, mount and close a LUKS2 container; the package layout along trust boundaries; key custody; the typed error model; the project-wide test strategy. Every `pkg/` export is named in a feature folder. Acceptance: a file written to a filesystem on an unlocked volume reads back unchanged after the volume is unmounted, closed, unlocked again and remounted. See [architecture](volumes/architecture.md). | [docs/volumes/](volumes/) |
| keyslots | shipped | Up to 32 keyslots wrap one volume key under different credentials; credentials are added and revoked without re-encrypting data; PBKDF2 and Argon2 costs are inherited and floored; the last bound keyslot is never removed. Acceptance: a volume with 32 keyslots written by go-luks2 opens in cryptsetup with the passphrases of its first, middle and last keyslots, a 33rd keyslot is refused, and adding, changing or removing a keyslot leaves every byte of the data area unchanged. See [architecture](keyslots/architecture.md). | [docs/keyslots/](keyslots/) |
| recovery-keys | shipped | Generate a random recovery credential from the library's CSPRNG, store it in an ordinary keyslot with its own KDF floor, and record it with a `systemd-recovery` token. Acceptance: a recovery key go-luks2 adds opens the volume in cryptsetup when typed as printed, and the volume then carries a `systemd-recovery` token that names the key's keyslot. See [architecture](recovery-keys/architecture.md). | [docs/recovery-keys/](recovery-keys/) |
| tokens | shipped | Read and write header token metadata in slots 0–31; the tokens the library writes hold no key material; produce credentials from outside the process through `KeyProvider` (helper commands, FIDO2). Acceptance: a volume holds tokens in slots 0–31 and refuses a 33rd, the `systemd-recovery` and `systemd-fido2` tokens go-luks2 writes contain no passphrase, credential or volume key, and a credential supplied by a `KeyProvider` opens the keyslot it was enrolled in. See [architecture](tokens/architecture.md). | [docs/tokens/](tokens/) |
| header | shipped | Read and write cryptsetup's binary header and JSON metadata, both copies, per LUKS2 On-Disk Format 1.1.4; bound an untrusted (damaged or hostile) header before spending CPU or locked memory on it; repair the primary copy from the secondary. `integrity.key_size` round-trips; a container requiring `inline-hw-tags` is preserved and refused with `ErrUnsupportedRequirement` for unlock, activation and every write. Acceptance: a volume whose primary header is destroyed opens in both go-luks2 and cryptsetup after the primary is restored from the secondary, and a header that asks for an excessive key-derivation cost is refused before any derivation starts. See [architecture](header/architecture.md). | [docs/header/](header/) |
| dm-crypt-activation | shipped | Turn an unlocked volume key into `/dev/mapper/<name>` by loading a dm-crypt table built from the header; roll back a failed activation; tear a mapping down. Lives in `pkg/dmcrypt` only. Acceptance: activating a volume creates `/dev/mapper/<name>`, where data written reads back; deactivating removes it; and an activation that fails while loading its table leaves no mapping, device node or keyring entry behind. See [architecture](dm-crypt-activation/architecture.md). | [docs/dm-crypt-activation/](dm-crypt-activation/) |
| kernel-keyring | shipped | Hand the volume key to dm-crypt as a `logon` keyring reference, never inline in the table; a startup preflight proves the keyring works; a keyring that cannot hold the key fails the operation. Acceptance: `dmsetup table --showkeys` on a mapping go-luks2 creates shows a `logon` keyring reference and not the key. See [architecture](kernel-keyring/architecture.md). | [docs/kernel-keyring/](kernel-keyring/) |
| loop-devices | shipped | Attach a regular file as a block device, find it by the backing file's device and inode, and detach it, refusing a device no longer backed by that file. Acceptance: a file attached as a loop device is found by its device and inode, even when named through a symbolic link, and a detach is refused when the loop device has since been attached to another file. See [architecture](loop-devices/architecture.md). | [docs/loop-devices/](loop-devices/) |
| filesystems | shipped | Make, check, repair, detect and inspect filesystems on a block device path, and mount and unmount them; independent of LUKS2. Acceptance: an XFS filesystem made on a block device reports its type, label and UUID, a check of a damaged one fails without writing to the device, and after a repair the check passes. See [architecture](filesystems/architecture.md). | [docs/filesystems/](filesystems/) |
| wipe | shipped | Crypto-erase destroys the header copies and keyslots; full-device sanitization overwrites the device. They are two separate calls, not one call with a mode flag. Acceptance: after a crypto-erase both header copies and the keyslots area read back as zeros and a restored header backup does not open the volume in cryptsetup, and a sanitization with zeros leaves every byte of its target zero. See [architecture](wipe/architecture.md). | [docs/wipe/](wipe/) |
| fips | shipped | Run under the Go Cryptographic Module in FIPS 140-3 mode; refuse Argon2 and SHA-1 keyslots in FIPS mode and never write SHA-1; import an existing volume onto approved KDFs with `MigrateToFIPS`. Acceptance: a volume cryptsetup formats with its default Argon2id keyslot is refused in FIPS mode with `ErrFIPSImportRequired`, and after `MigrateToFIPS` it opens in FIPS mode and in cryptsetup with the same data. See [architecture](fips/architecture.md). | [docs/fips/](fips/) |
| cryptsetup-interop | shipped | The format is cryptsetup's, and interop runs both ways; a cryptsetup-written volume opens, except where [architecture](cryptsetup-interop/architecture.md) lists a stricter check; the measured two-way interop matrix. Acceptance: for every format in the measured matrix, a volume cryptsetup writes opens in go-luks2, a volume go-luks2 writes opens in cryptsetup, and each tool reads the data the other wrote. | [docs/cryptsetup-interop/](cryptsetup-interop/) |
| release | in progress | Publish in the project's own repository, which is public, as the GitHub release of a signed, annotated release tag; the release's source archive is the archive export of that tag and carries no lab value and no internal-only file, a guarantee for the archive and not for the rest of the repository: the files it leaves out stay readable at the tag and in the history, so what must not be public is never committed; versions follow the [versioning policy](README.md#versioning-policy). The public release is a release candidate, published in that repository only. See [Release criteria](#release-criteria). Acceptance: the project's own repository carries a release candidate, as the GitHub release of its signed, annotated tag, whose source archive is the archive export of that tag and holds no lab value and no internal-only file, and every item in both lists of the [Release criteria](#release-criteria) is true. Row issue #533. | none |
| integrity | shipped | Format and activate a volume with an authenticated segment (dm-crypt over dm-integrity, as cryptsetup writes it): a modified sector fails to read. Caller-chosen cipher and integrity mode, default `aes-xts-plain64` with HMAC-SHA-256; FIPS mode admits approved combinations only; the integrity key is held as the volume key is; two-way cryptsetup interop. Acceptance: a volume go-luks2 formats with `hmac(sha256)` integrity opens in cryptsetup, one cryptsetup formats with `--integrity hmac-sha256` opens in go-luks2, and a sector modified on the device fails to read in both tools. Row issue #597. | [docs/integrity/](integrity/) |
| online-key-rotation | in progress | Replace the key of an open, mounted volume in place; resume after a crash with no data loss; every keyslot ends bound to the new key. The same operation changes cipher or integrity mode, so retiring an algorithm is a rotation. Reencryption state is cryptsetup's, resumable by either tool. On main: an inactive volume, library only. Acceptance: while its filesystem stays mounted, a volume is re-encrypted in place under a new key and, when the caller asks, a new cipher or integrity mode; after a crash part-way, go-luks2 or cryptsetup resumes the run and no data is lost; and at the end every keyslot opens the volume with the new key. Row issue #598. | [key rotation of an inactive volume](volumes/architecture.md#key-rotation) |
| public-surface-stability | in progress | List every public surface with its version: each `pkg/` package's exported API (semantic versioning), the `luks2` verbs, flags and output, and header token types. Free to change until the platform's production release of version 1, the release candidates included; then additive change only within a major version, a deprecated name that keeps working until the next major version and through at least two minor releases after the one that deprecates it, a CI-tested upgrade. Guards: `make api-diff`, the interop matrix, golden release headers. Acceptance: from the platform's production release of version 1, every exported `pkg/` API, every `luks2` verb, flag and output, and every token type go-luks2 writes is listed with its version; CI fails when one is removed or changed incompatibly within a major version, when cryptsetup interop breaks, or when a volume from the previous release cannot be opened and upgraded; and the release notes state a deprecation period before any removal. Row issue #599; the list of approved breaks, and the release notes that name each one: #838. | [docs/public-surface-stability/](public-surface-stability/) |
| keyslot-parameters | shipped | The keyslot-area cipher and key size and the FIPS-migration digest are header format parameters, written and read as cryptsetup does (defaults `aes-xts-plain64`/512 and PBKDF2-SHA-256). Acceptance: a volume cryptsetup formats with `--keyslot-cipher aes-cbc-essiv:sha256` opens here, and one go-luks2 formats with a non-default keyslot cipher opens in cryptsetup. Row issue #606. | [docs/keyslot-parameters/](keyslot-parameters/) |
| sbom | in progress | Every release publishes a signed CycloneDX JSON SBOM for each artifact it ships, attached to the GitHub release. Every PR checks the licence of each resolved dependency against `docs/licence-allowlist` (MIT, BSD-2-Clause, BSD-3-Clause, Apache-2.0, ISC, file-level MPL-2.0, and owner-approved exceptions with a reason); a licence off the list fails the PR. Acceptance: every GitHub release carries a CycloneDX JSON SBOM with a signature that verifies for each artifact it ships, and a pull request fails CI when a resolved dependency has a licence that is neither listed in `docs/licence-allowlist` nor covered by an approved exception there. On main: the licence check; no release carries an SBOM yet. Row issue #633. | [docs/sbom/](sbom/) |
| docs-match-main | in progress | The SPEC statuses, every `docs/<feature>/` folder, the README, the API and SDK reference and the operator guides describe what main does today. Acceptance: the SPEC statuses, every `docs/<feature>/` folder, the README, the API and SDK reference and the operator guides have each been checked against main and state what its code does. Row issue #652. | none |
| maintenance | in progress | Dependency updates (Dependabot and manual) and CI-configuration changes (template adoptions, workflow fixes) land as pull requests from `row/564-maintenance`, never from a branch outside a row. The row stays open, has no dev-complete milestone and never gates a release. Row issue #564. | none |

## Interfaces

- SDK: [`pkg/luks2`](volumes/api.md), the rootless, exec-free core.
- SDK: [`pkg/dmcrypt`](dm-crypt-activation/api.md), activation and the [kernel keyring](kernel-keyring/api.md).
- SDK: [`pkg/keyprovider`](tokens/api.md), credential providers that exec a helper.
- SDK: [`pkg/loop`](loop-devices/api.md), loop devices.
- SDK: [`pkg/filesystem`](filesystems/api.md), filesystems.
- SDK: [`pkg/wipe`](wipe/api.md), full-device sanitization.
- CLI: [`luks2`](volumes/cli.md) (`cmd/luks2`), with each feature folder's `cli.md`.
- API transport: none. See [Boundaries](#boundaries).
- Consumer: go-xkms's `luks` feature, the stack's single LUKS implementation.
- Credentials and keys cross `pkg/luks2` and `pkg/keyprovider` as go-enclave's
  `enclave.ByteAccess`, unchanged and not renamed; go-enclave's functions are
  not re-exported: a consumer imports go-enclave to call them, such as
  `enclave.HardenProcess`.

## Release criteria

The dev-complete milestone (M7) closes when every item in the first list
below is true. Until go-trusted-platform is dev complete too, only `-alpha`
tags are cut; an `-rc.N` is cut only if something needs one, and the
release-candidate tags already cut stay as they are. Release candidates,
staging and the release come after, in the second list. The public release is
a release candidate, `v1.1.0-rc.N`, not `v1.1.0`: there is no stable v1 of go-luks2
before go-trusted-platform has its v1 (recorded on #533). It
is published once every item in both lists is true.

Dev complete:

- Every feature row in [Features](#features) is shipped, apart from release,
  whose publish steps are the second list, the standing maintenance row,
  which never gates a release, and public-surface-stability, which closes
  at the platform's production release of version 1. Open: online-key-rotation,
  sbom and
  docs-match-main.
- Every seam row that a consumer's SPEC names on go-luks2 is shipped on
  go-luks2's side: the API, named here, and its tests. Today that is go-xkms's
  `luks` feature row, the direct consumer, and go-trusted-platform's `luks`
  release criterion "a real backend on go-luks2; FIPS activation restrictions
  hold", whose backend imports go-luks2 directly. go-luks2 ships each part in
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
- Every document carries its status banner and `Last verified:` stamp. Done.
- `docs/SPEC.md` and `ROADMAP.md` are present and agree. Done.
- go-enclave is pinned at a released tag, never a pseudo-version: an
  `-alpha` tag while only `-alpha` tags are cut. Done.
- The internal-only files are excluded from the archive export, and the
  releasability gate passes on that export. Done.

After dev complete, once go-trusted-platform is dev complete:

- The API is stable: the `pkg/` exports named in the feature folders do not
  change before the published release candidate. Nothing is frozen before
  the platform's production release of version 1. Open.

- A release candidate is tagged and checked from a consumer's point of view
  after the tag exists. Open.
- go-enclave has a release candidate, pinned here before this project's
  release candidate is tagged. Open, outside this repository.
- The joint staging run on the release candidate has passed, and its pass is
  recorded on #533. Open.
- The publish in the project's own repository, as the GitHub release of the
  signed, annotated tag, is approved, with the public version: the release
  candidate, published only there. Open: the approval recorded on #533 is for
  a publish to a public mirror, and one for this place is not recorded yet.
