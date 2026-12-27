# Integrity — architecture

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

An authenticated segment is dm-crypt authenticated encryption over
dm-integrity, as cryptsetup writes it for `luksFormat --integrity`. Each
sector carries a tag; a sector whose data or tag was changed fails to read
with `EIO` instead of returning altered data. This library formats such
volumes, unlocks and maps them, and maps volumes cryptsetup formatted.

How the two device-mapper layers are built, and what a tag does and does not
detect, is in
[dm-crypt activation](../dm-crypt-activation/architecture.md#authenticated-segments-dm-crypt-over-dm-integrity).
This page covers the parameter model, formatting and the trust boundaries.

## The shape chosen

- **One closed table of combinations** (`table` in
  `internal/integrity/integrity.go`). Each entry fixes the segment
  encryption, the integrity type, the accepted cipher key sizes, the
  integrity key size, the tag size, the dm-crypt cipher string and whether
  FIPS mode admits it:

  | Encryption | Integrity type | Cipher key | Integrity key | Tag | dm-crypt cipher | FIPS |
  |---|---|---|---|---|---|---|
  | `aes-xts-plain64` | `hmac(sha256)` (default) | 32 or 64 bytes | 32 bytes | 32 bytes | `capi:authenc(hmac(sha256),xts(aes))-plain64` | admitted |
  | `aes-xts-plain64` | `hmac(sha512)` | 32 or 64 bytes | 64 bytes | 64 bytes | `capi:authenc(hmac(sha512),xts(aes))-plain64` | admitted |
  | `aes-gcm-random` | `aead` | 32 bytes | none | 28 bytes (16-byte tag, 12-byte IV) | `capi:gcm(aes)-random` | refused |

  Anything else is `ErrUnsupported`: `crc32c`, `crc32`, `xxhash64`,
  `poly1305`, `hmac(sha1)`, `cmac(aes)`, `none`, an unknown name, or a
  listed type with another encryption.
- **The volume key is one buffer: the cipher key, then the integrity key.**
  That is the authenc key layout dm-crypt expects. `integrity.Params` carries
  sizes only (`KeyLayout`, `VolumeKeyBytes`), never slices of the key.
  Keyslots and the digest cover the whole combined key, and activation hands
  it to the kernel whole through the same keyring handoff as a plain volume
  key; dm-crypt splits it.
- **Format writes the header, then the data area**, in cryptsetup's order
  (`formatIntegrityData` in `pkg/dmcrypt/formatintegrity.go`):
  1. zero the 8 superblock sectors at the segment offset;
  2. load a short dm-integrity table so the kernel writes a fresh
     superblock, then remove it;
  3. activate the stacked pair under a temporary name,
     `temporary-luks2-<pid>-<random>`;
  4. write zeros over the whole top device, so every sector carries a valid
     tag;
  5. tear both mappings down.

  Without step 4 a read of any sector never written fails its tag check.
- **The header records the integrity member as cryptsetup 2.7 writes it**:
  `type`, `journal_encryption` `"none"`, `journal_integrity` `"none"`, no
  `key_size`. A header cryptsetup wrote is read through a decoded view
  (`header.SegmentIntegrity`); the raw member is what re-encodes, so it
  re-encodes byte for byte.

## Rejected alternatives

- **Splitting the volume key into a cipher key buffer and an integrity key
  buffer.** Rejected: one buffer keeps the key's custody identical to an
  unauthenticated volume key, and dm-crypt takes the combined key anyway.
- **pkg/luks2 calling pkg/dmcrypt directly to format the data area.**
  Impossible: pkg/dmcrypt imports pkg/luks2. pkg/dmcrypt registers its
  formatter from `init` through `integrity.SetDataFormatter`; `Format` with
  `Integrity` set refuses with `ErrUnsupported` when none is registered,
  before anything is written.
- **An open set of integrity types passed through to the kernel.** Rejected:
  the table is closed so each admitted combination has known key and tag
  sizes and a known FIPS status. Checksums (`crc32c`, `xxhash64`) give no
  authentication.
- **dm-integrity journals.** Only `journal_encryption` and
  `journal_integrity` `"none"` are accepted; any other value is
  `ErrUnsupported` at unlock.
- **File-backed authenticated volumes.** dm-integrity maps a block device;
  `create` refuses `--integrity` on a file path, saying `--integrity needs a
  block device` for a path that does not exist yet and `file already exists` for
  an existing file, and creates or changes no file.
- **Skipping the zero pass** (cryptsetup's `--integrity-no-wipe`). Not
  offered: a volume without it reads `EIO` on every sector not yet written.

## Trust boundaries

- **FIPS mode.** `aes-gcm-random` with `aead` is refused with
  `ErrFIPSNotApproved` at format and at unlock: random-IV AES-GCM under one
  key across every sector of a disk exceeds the SP 800-38D invocation bound.
  The two HMAC combinations are admitted.
- **Caller parameters.** The segment cipher and the integrity type are
  chosen by the caller (`FormatParams.Integrity` with the cipher,
  `luks2 create --integrity`) among the table's entries, and recorded in the
  header as cryptsetup records them; the default is `aes-xts-plain64` with
  `hmac(sha256)`. Selection follows go-xkms's
  [cryptographic agility contract](https://github.com/automate-the-things/go-xkms/blob/main/docs/crypto-agility/engineering.md).
- **The kernel.** Tags are computed and checked by dm-crypt and dm-integrity
  in the kernel. This library writes no tag itself; it builds the tables
  cryptsetup builds and reads the superblock the kernel wrote.
- **The superblock on the medium.** It is read before mapping, by reopening
  the volume's path and checking that it is still the same device number; a
  bad magic, an unknown version, a size past the segment, or a tag or block
  size other than the header's is refused before any device-mapper device is
  created.
- **Freshness is not protected.** A sector or device written back to an
  older authentic copy reads back without error. A caller that needs
  rollback protection keeps a counter or device hash outside the volume.

## Limits

- Reencryption refuses a segment with an integrity member
  (`ErrUnsupported`, `pkg/luks2/reencrypt.go`).
- Activation maps exactly one crypt segment.
- `aead` over `aes-gcm-random` is reachable from `luks2.FormatParams`, not
  from the CLI, which has no cipher flag.
