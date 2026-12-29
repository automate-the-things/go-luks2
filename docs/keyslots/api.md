# Keyslots — API

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

The Go API, embedded transport only. go-luks2 is an embedded Go
library; it has no REST, gRPC, QUIC, MCP or Unix-socket transport.

| Capability | Embedded (Go call) |
|---|---|
| Test a passphrase | `(*Volume).Unlock(ctx, pass)`, then `(*Key).Destroy()` |
| Add a passphrase | `(*Volume).AddKeyslot(ctx, key, pass, KeyslotParams) (KeyslotInfo, error)` |
| Change a passphrase in place | `(*Volume).ChangeKeyslot(ctx, key, pass, KeyslotParams) (KeyslotInfo, error)`; it rewrites the keyslot `key` was unlocked from, `(*Key).Keyslot()` |
| Set a keyslot's priority | `KeyslotParams.Priority`: `PriorityIgnore`, `PriorityNormal` or `PriorityPrefer`; the zero value `PriorityDefault` makes a new slot normal and leaves a changed slot's priority as it was |
| Remove a keyslot | `(*Volume).RemoveKeyslot(ctx, slot) error` (guarded, not authenticated); the volume must not be mounted or mapped |
| List keyslots | `(*Header).Keyslots() []KeyslotInfo`, from `(*Volume).Header(ctx)` |
| Test one keyslot by number | `(*Volume).UnlockKeyslot(ctx, slot, pass) (*Key, error)`; a slot that does not exist or is not bound to the data segment is `ErrKeyslotNotFound`, before any derivation |
| Choose the slot number | `KeyslotParams.Slot` (`*int`); nil takes the lowest free slot; `ChangeKeyslot` ignores it |
| Set a keyslot's area cipher | `KeyslotParams.KeyslotCipher` and `KeyslotParams.KeyslotKeySize` (bits); zero means `aes-xts-plain64`, keyed at the volume key's length for AES-XTS (else 512), or 256 for an AES-CBC area; FIPS mode takes only AES-XTS at 256 or 512 bits; `ChangeKeyslot` ignores both |
| Set a keyslot's KDF cost | `KeyslotParams.KDF`, a `KDFParams` (`KDFParams.Validate`); `KDFType` is `KDFPBKDF2`, `KDFArgon2id` or `KDFArgon2i`; for `AddKeyslot` the zero value is `DefaultKDFType()` (named by `DefaultKDFSpec()`), an Argon2 keyslot taking the volume's own Argon2 cost; for `ChangeKeyslot` it keeps the slot's KDF, except that PBKDF2-SHA1 becomes PBKDF2-SHA256 |

The keyslot limit is `MaxKeyslots` (32, ids 0–31). `Key` is the volume key
(`pkg/luks2/key_v2.go`); destroy it with `(*Key).Destroy()` when done.

| Error | Returned when |
|---|---|
| `ErrWrongKey` | A key was compared against the header's digests and matched none, or a keyslot just written did not open to the volume key and was rolled back |
| `ErrKeyslotNotFound` | No such keyslot, one that cannot be tried, a `Slot` outside 0–31, or a `ChangeKeyslot` key that came from no keyslot (`UnlockWithVolumeKey`) |
| `ErrNoKeyslots` | No bound keyslot the scan may try (every one is `ignore`, or none exists) |
| `ErrLastKeyslot` | `RemoveKeyslot` would leave no keyslot that can open the volume |
| `ErrKeyslotAreaOverlap` | `RemoveKeyslot` or `ChangeKeyslot` refused: the slot's area overlaps another keyslot that still holds a key, or a data segment, or lies outside the keyslots area |
| `ErrOrphanedKeyslot` | `AddKeyslot`, `Enroll`, `AddRecoveryKey` or `MigrateToFIPS` wrote a keyslot that did not open when it was read back, or `Enroll` or `AddRecoveryKey` could not write its token, and the keyslot could not be removed. `errors.As` finds an `*OrphanedKeyslotError`, whose `Keyslot` is the slot number |
| `ErrNoSpace` | No free keyslot number, or no room in the keyslots area for another keyslot or for the copy `ChangeKeyslot` writes before it wipes the old one |
| `ErrUnsupported` | An area cipher or KDF this package does not implement; in FIPS mode also a non-XTS area cipher or an area key that is not 256 or 512 bits (then also `Is ErrFIPSNotApproved`) |
| `ErrInvalidArgument` | The key is nil, `Priority` is not one of the four values, `Slot` is already in use, the KDF hash is SHA-1 (`ErrFIPSNotApproved` in FIPS mode), or `KeyslotKeySize` is not a whole number of bytes or cannot key the area cipher (`pkg/luks2/keyslotparams.go`) |
| `ErrDeviceInUse` | `RemoveKeyslot` on a block device that is mounted, mapped or held open exclusively |
| `ErrFIPSNotApproved` | In FIPS mode, an Argon2 KDF, SHA-1, or a keyslot area cipher or key size FIPS mode does not take |
| `ErrFIPSImportRequired` | In FIPS mode, no keyslot opened and the only ones that could not be tried need an algorithm FIPS mode refuses |
| `ErrInvalidHeader` | The header is malformed, or asks one unlock for more key derivation than any cryptsetup header can |
| `ErrProtectedMemory` | No locked memory, or more than the process allocator's budget |
| `*KDFCostError` | A KDF cost is outside its permitted range (`Is ErrInvalidArgument`) |
| `*KDFCalibrationError`, `ErrKDFCalibration` | PBKDF2 calibration could not run, or `IterTime` is negative or over 600 s (then also `Is ErrInvalidArgument`); fields `Hash`, `TargetMs` (requested budget), `Probe` (largest iteration count run), `Elapsed` (how long it took) and `Err` |

No request/response schema, status code mapping or `scp` permission applies:
there is no transport boundary inside this call. See
[volumes/api.md](../volumes/api.md) for the volume calls these build on.
