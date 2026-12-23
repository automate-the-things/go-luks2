# Keyslots — API

> **Status: NORMATIVE** · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The Go API, embedded transport only. go-luks2 is an embedded Go
library; it has no REST, gRPC, QUIC, MCP or Unix-socket transport.

| Capability | Embedded (Go call) |
|---|---|
| Test a passphrase | `(*Volume).Unlock(ctx, pass)`, then `(*Key).Destroy()` |
| Add a passphrase | `(*Volume).AddKeyslot(ctx, key, pass, KeyslotParams) (KeyslotInfo, error)` |
| Change a passphrase in place | `(*Volume).ChangeKeyslot(ctx, key, pass, KeyslotParams) (KeyslotInfo, error)` |
| Set a keyslot's priority | `KeyslotParams.Priority`: `PriorityIgnore`, `PriorityNormal` or `PriorityPrefer`; the zero value `PriorityDefault` makes a new slot normal and leaves a changed slot's priority as it was |
| Remove a keyslot | `(*Volume).RemoveKeyslot(ctx, slot) error` (guarded, not authenticated) |
| List keyslots | `(*Header).Keyslots() []KeyslotInfo`, from `(*Volume).Header(ctx)` |
| Test one keyslot by number | `(*Volume).UnlockKeyslot(ctx, slot, pass) (*Key, error)`; a slot that does not exist or is not bound to the data segment is `ErrKeyslotNotFound`, before any derivation |
| Choose the slot number | `KeyslotParams.Slot` (`*int`); nil takes the lowest free slot; `ChangeKeyslot` ignores it |
| Set a keyslot's area cipher | `KeyslotParams.KeyslotCipher` and `KeyslotParams.KeyslotKeySize` (bits); zero means `aes-xts-plain64`, keyed at the volume key's length for AES-XTS (else 512), or 256 for an AES-CBC area; FIPS mode takes only AES-XTS at 256 or 512 bits; `ChangeKeyslot` ignores both |
| Set a keyslot's KDF cost | `KeyslotParams.KDF`, a `KDFParams` (`KDFParams.Validate`); `KDFType` is `KDFPBKDF2`, `KDFArgon2id` or `KDFArgon2i`; the zero value is `DefaultKDFType()`, named by `DefaultKDFSpec()` |

The keyslot limit is `MaxKeyslots` (32, ids 0–31). `Key` is the volume key
(`pkg/luks2/key_v2.go`); destroy it with `(*Key).Destroy()` when done.

| Error | Returned when |
|---|---|
| `ErrWrongKey` | A key was compared against the header's digests and matched none |
| `ErrKeyslotNotFound` | No such keyslot, or one that cannot be tried |
| `ErrNoKeyslots` | No bound keyslot the scan may try (every one is `ignore`, or none exists) |
| `ErrLastKeyslot` | `RemoveKeyslot` would leave no keyslot that can open the volume |
| `ErrKeyslotAreaOverlap` | `RemoveKeyslot` refused: wiping the slot's area would also wipe key material of a keyslot that can still open the volume |
| `ErrNoSpace` | The keyslots area has no room for another keyslot |
| `ErrUnsupported` | An area cipher or KDF this package does not implement; in FIPS mode also a non-XTS area cipher or an area key that is not 256 or 512 bits (then also `Is ErrFIPSNotApproved`) |
| `ErrInvalidArgument` | `KeyslotKeySize` is not a whole number of bytes or cannot key the area cipher (`pkg/luks2/keyslotparams.go`) |
| `*KDFCostError` | A KDF cost is outside its permitted range (`Is ErrInvalidArgument`) |
| `*KDFCalibrationError`, `ErrKDFCalibration` | PBKDF2 calibration could not run; fields `Hash`, `TargetMs` (requested budget), `Probe` (largest iteration count run), `Elapsed` (how long it took) and `Err` |

No request/response schema, status code mapping or `scp` permission applies:
there is no transport boundary inside this call. See
[volumes/api.md](../volumes/api.md) for the general Layer 0 statement this
folder inherits.
