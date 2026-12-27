# Integrity — engineering

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

Design is in [architecture.md](architecture.md); the two device-mapper
tables are in
[dm-crypt-activation/architecture.md](../dm-crypt-activation/architecture.md#authenticated-segments-dm-crypt-over-dm-integrity).

## Where the code is

| Concern | File |
|---|---|
| Combination table, FIPS gate, key and tag sizes, dm-crypt strings | `internal/integrity/integrity.go` |
| The header's `integrity` member | `header.SegmentIntegrity`, `(*Segment).Integrity`, `SetIntegrity`, `HasIntegrity` in `internal/header` |
| `FormatParams.Integrity`, the combined key, the header member | `pkg/luks2/format.go`, `pkg/luks2/formatintegrity.go` |
| Segment admission at unlock, `Target.Integrity` | `pkg/luks2/unlock.go`, `pkg/luks2/key_v2.go` |
| Keyslot key sizes for authenticated segments | `pkg/luks2/keyslotscreen.go` |
| Superblock check, stacked activation, removal | `pkg/dmcrypt/activate.go` |
| Data-area format and zero pass | `pkg/dmcrypt/formatintegrity.go` |
| `--integrity` flag | `internal/cli/create.go` |

## Invariants

- **Closed set.** Only the three combinations in `table` are formatted or
  mapped. `integrity.Select` (format) and `integrity.FromSegment` (unlock)
  both go through `lookup`; neither passes an unknown type to the kernel.
- **One key buffer.** The volume key is the cipher key followed by the
  integrity key. `integrity.Params` returns sizes only. The key stays in
  locked memory and reaches dm-crypt through the keyring handoff, as a
  plain volume key does.
- **Sizes agree before any device-mapper device is created.** At unlock the segment is
  checked against the size its keyslots record (`segmentVolumeKeyBytes`);
  `segmentTargetIntegrity` checks the unlocked key size again; the
  superblock's tag size, block size and provided sectors are checked against
  the segment.
- **Keyslot screening.** A keyslot may declare a combined size
  (`integrity.VolumeKeySizes`: 64, 96 or 128 bytes; 32 is an AES size too)
  only when every segment its digests bind carries an `integrity` member. A
  plain segment keeps the AES data-cipher sizes.
- **Keyslot area.** Keyslot 0's default area cipher takes a 512-bit key for
  an authenticated segment, as cryptsetup writes; `KeyslotKeySize` or a
  non-XTS `KeyslotCipher` still decide it when given.
- **Header byte for byte.** A header cryptsetup wrote keeps its raw
  `integrity` member, including a `key_size` cryptsetup 2.7 does not write.
  `Format` writes `type`, `journal_encryption` `"none"` and
  `journal_integrity` `"none"`, no `key_size`.
- **Fresh superblock.** The superblock is read after dropping the page cache
  for the device, so the read sees what the kernel wrote.
- **Two concurrent formats in one process do not collide.** The temporary
  mapping name carries the process ID and four random bytes.

## Paths that fail closed

| Path | Refusal | Error |
|---|---|---|
| `Format` with an unknown type, encryption or cipher key size | before the device is locked or written | `ErrUnsupported` |
| `Format` with `aead` in FIPS mode | before the device is locked or written | `ErrFIPSNotApproved` |
| `Format` with pkg/dmcrypt not linked | before the device is locked or written | `ErrUnsupported` |
| Unlock of an unsupported segment, a journal, a disagreeing `key_size`, a wrong key size | before any key is derived | `ErrUnsupported` |
| Unlock of `aead` in FIPS mode | before any key is derived | `ErrFIPSNotApproved` |
| Superblock with bad magic, an unknown version, a size past the segment, or the wrong tag or block size | before any device-mapper device is created | `ErrInvalidHeader` |
| `<name>_dif` longer than `dmcrypt.MaxNameLength` | before any device-mapper device is created | `dmcrypt.ValidateName`'s error |
| Failure loading either layer | both layers removed | the load error, joined with any rollback error |
| Failure in the zero pass | both layers removed; the header stays | the write error, joined with the teardown error |
| `Deactivate` finds `<name>_dif` of another volume | left in place | none |
| `Deactivate` cannot remove `<name>_dif` | reported with the `dmsetup remove` command | `dmcrypt.ErrStillLive` |
| Reencryption of an authenticated segment | refused when the segment is resolved | `ErrUnsupported` |

A data-area failure after the header is written leaves a header with an
unformatted data area, as cryptsetup does. Formatting again redoes both.

## Tests

- Unit: `internal/integrity/integrity_test.go`,
  `internal/integrity/formatter_test.go`, `pkg/luks2/formatintegrity_test.go`,
  `pkg/luks2/unlock_test.go`, `pkg/luks2/keyslotscreen_test.go`,
  `pkg/dmcrypt/formatintegrity_test.go`, `pkg/dmcrypt/activate_test.go`,
  `internal/cli/create_integrity_test.go`.
- Integration (root, device-mapper, cryptsetup), in
  `test/integration/interop`:
  `TestCompatIntegrityVolumeOpensOverDmIntegrity` (cryptsetup formats, we
  open), `TestCompatOurIntegrityVolumeOpensInCryptsetup` (we format,
  cryptsetup opens; a flipped byte reads `EIO`),
  `TestCompatIntegrityReplayIsNotDetected` (an older copy reads back),
  `TestCompatIntegrityKeySizeSurvivesBothTools` (`integrity.key_size`
  re-encodes byte for byte), and
  `TestFormatZeroPassWriteFailureLeavesNoMapping` and
  `TestFormatZeroPassCanceledLeavesNoMapping` (a failed or canceled zero pass
  removes both layers).
