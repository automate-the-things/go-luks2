# Recovery keys — API

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

The Go API, embedded transport only. go-luks2 is an embedded Go
library; it has no REST, gRPC, QUIC, MCP or Unix-socket transport. The
recovery-key API is in `pkg/luks2/recovery.go`.

| Capability | Embedded (Go call) |
|---|---|
| Generate a key, no volume touched | `NewRecoveryKey(opts ...RecoveryKeyOption) (*RecoveryKey, error)` |
| Print the key | `(*RecoveryKey).WriteTo(io.Writer) (int64, error)` |
| Add a generated key to a volume | `(*Volume).AddRecoveryKey(ctx, key *Key, rk *RecoveryKey, KeyslotParams) (Enrollment, error)` |
| Verify a key still opens the volume | `(*Volume).Unlock(ctx, pass enclave.ByteAccess) (*Key, error)` with the `ParseRecoveryKey` result, then `(*Key).Destroy` |
| Parse typed or pasted input | `ParseRecoveryKey(text enclave.ByteAccess) (enclave.ByteAccess, error)`: trims surrounding whitespace, decodes nothing |
| Choose the format | `WithRecoveryFormat(RecoveryKeyFormat) RecoveryKeyOption`: `RecoveryDashed` (the default), `RecoveryHex` or `RecoveryBase64`; `ParseRecoveryKeyFormat(name string) (RecoveryKeyFormat, error)` reads the name `RecoveryKeyFormat.String` prints |
| Choose the length | `WithRecoveryLength(n int) RecoveryKeyOption`, random bytes, at least `DefaultRecoveryKeyLength` (32) and no longer rendered than `MaxPassphraseLength` |
| Inspect a key | `(*RecoveryKey).Format() RecoveryKeyFormat`, `(*RecoveryKey).Hash() string` (the printed digest) |
| Discard a key | `(*RecoveryKey).Destroy()`, idempotent and nil-safe |
| What was enrolled | `Enrollment{Keyslot KeyslotInfo; Token int}`; the token's type is `TokenTypeRecovery` (`systemd-recovery`) |

| Error | Returned when |
|---|---|
| `ErrInvalidArgument` | An unknown format, a length outside the bounds above, or, to `AddRecoveryKey`, a nil `key` or `rk`, a `Slot` already in use, an invalid `Priority` or a KDF cost out of range (`*KDFCostError`) |
| `ErrKeyslotNotFound` | `KeyslotParams.Slot` is outside 0–31 |
| `ErrWrongKey` | `AddRecoveryKey`'s `key` matches no digest in the volume's header |
| `ErrFIPSNotApproved` | A KDF, hash or keyslot cipher that FIPS 140-3 mode refuses |
| `ErrUnsupported` | `AddRecoveryKey` was given a KDF, hash or keyslot cipher this package does not implement |
| `ErrInvalidCredential` | `ParseRecoveryKey` got empty input or more than one line |
| `ErrReadOnly` | `AddRecoveryKey` on a volume opened `WithReadOnly()` |
| `ErrClosed` | `AddRecoveryKey` on a closed volume |
| `ErrNoSpace` | No free token slot, no free keyslot or no room in the keyslots area (checked before the keyslot is written) |
| `ErrIO` | `WriteTo`'s writer failed; also the default kind when the token write failed and the keyslot was removed again |
| `ErrProtectedMemory` | `WriteTo` could not reach the locked memory holding the key, or `AddRecoveryKey`'s `key` was destroyed |
| `*OrphanedKeyslotError`, `ErrOrphanedKeyslot` | The token write failed, or the new keyslot did not open when it was read back, and the keyslot could not be removed. `errors.As` finds the `*OrphanedKeyslotError`; its `Keyslot` is the slot to remove |

No request/response schema, status code mapping or `scp` permission applies.
See [volumes/api.md](../volumes/api.md) for the transport statement this
folder inherits.
