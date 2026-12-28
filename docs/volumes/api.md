# Volumes — API

> **Status: NORMATIVE** · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The Go API, embedded transport only. go-luks2 is an embedded Go
library; it has no REST, gRPC, QUIC, MCP or Unix-socket transport.

| Transport | Form |
|---|---|
| Embedded (Go call) | `pkg/luks2` directly; see [engineering.md](engineering.md#exported-surface) for the volume-lifecycle surface |
| Unix socket | None |
| REST | None |
| gRPC | None |
| QUIC | None |
| MCP | None |

There is no request/response schema, status code mapping or `scp` permission
to document here: this library has no process boundary of its own. A consumer
that re-exposes volume operations over one of those transports (for example
go-trusted-platform's `services/luks` re-export frontage) documents that
mapping in its own repository, not here.

## Volume lifecycle identifiers

Signatures are in [engineering.md](engineering.md#exported-surface) and
`go doc`; this table names what each call is for.

| Capability | Embedded (Go call) |
|---|---|
| Open a container | `Open(ctx, path, ...Option) (*Volume, error)`; options `WithReadOnly()` and `WithLockWait(d)` (default `DefaultLockWait`) |
| The handle | `Volume`, `(*Volume).Path()`, `(*Volume).Close()` (idempotent) |
| Create a container | `(*Volume).Format(ctx, pass, FormatParams)`; `FormatParams.Validate`; zero fields mean `DefaultCipher`, `DefaultKeySize` (256 bits for `aes-gcm-random`), `DefaultHash`, `DefaultSectorSize` and `DefaultKDFType()`; `FormatParams.Integrity` formats an authenticated segment (dm-integrity under dm-crypt, data area zeroed through the pair; needs `pkg/dmcrypt` linked in) |
| Unlock | `(*Volume).Unlock`, `(*Volume).UnlockKeyslot`, `(*Volume).UnlockWithProvider`, `(*Volume).UnlockWithVolumeKey`, each returning a `*Key` (`Key.Keyslot`, `Key.Size`, `Key.Destroy`) |
| Geometry for activation | `(*Volume).Target(ctx, key) (*Target, error)`; `Segment` (a `Size` of `SizeDynamic` runs to the end of the device); `TargetIntegrity` (`Target.Integrity`: tag size, authenticated dm-crypt cipher and `integrity:` argument of an authenticated segment, nil otherwise); `Target` fields: `Major`, `Minor` (backing device), `Offset`, `Length` (bytes), `Cipher`, `KeySize` (bits), `IVOffset` (the segment's IV tweak), `SectorSize`, `Flags`, `Integrity` |
| Crypto-erase | `(*Volume).Erase(ctx)` |
| Key rotation | `(*Volume).Reencrypt(ctx, key, ReencryptParams)`, `(*Volume).ResumeReencrypt(ctx, pass, ReencryptParams)`, each returning the new `*Key`; `ReencryptKeyslot` (name every keyslot of the old key, with its credential), `ReencryptProgress`; resilience `ReencryptResilienceJournal` (default), `ReencryptResilienceChecksum` (a fresh run is refused with `ErrUnsupported`; a run another tool started is resumed), `ReencryptResilienceNone` (a crash inside a hot zone loses that zone's data). The volume must be inactive: an active one is refused with `ErrDeviceInUse`. A data segment with integrity is refused with `ErrUnsupported` before any header write. An interrupted run leaves the volume refusing `Unlock` with `ErrUnsupportedRequirement` until `ResumeReencrypt` finishes it ([errors and recovery](engineering.md#offline-reencryption-data-path)) |
| Passphrase policy | `ValidatePassphrase(pass)`, `MinPassphraseLength`, `MaxPassphraseLength` |

| Error | Returned when |
|---|---|
| `Error` | The one error struct (`Op`, `Path`, `Kind`, `Detail`, `Err`); `Kind` is a sentinel below or `ctx.Err()` |
| `ErrClosed`, `ErrReadOnly` | The handle was closed, or opened `WithReadOnly` and asked to write |
| `ErrNotLUKS2`, `ErrInvalidHeader`, `ErrUnsupported`, `ErrUnsupportedRequirement` | The header is LUKS of another version (LUKS1, most often), is malformed, or declares a mandatory requirement or a layout this library does not implement |
| `ErrWrongKey`, `ErrNoKeyslots` | A credential was tried and did not verify against the segment's digest; or no usable keyslot exists, so no credential was tried |
| `ErrInvalidArgument`, `ErrInvalidCredential`, `ErrIO`, `ErrNoSpace` | Module-wide kinds: a bad operand, a credential outside the policy, an I/O failure, no room in the header |
| `ErrDeviceNotFound`, `ErrPermissionDenied`, `ErrDeviceInUse`, `ErrDeviceChanged`, `ErrDeviceCacheStale` | The device layer's refusals |
| `ErrLockContended`, `ErrMetadataLockUnavailable`, `LockTimeoutError` | A lock could not be taken within `WithLockWait`; `LockTimeoutError` has `Path`, `Waited`, `Attempts` and `Err` |
| `ErrProtectedMemory`, `ErrNotLockedMemory`, `NotLockedMemoryError` | Key custody: no locked memory, or a caller's handle that is not locked memory; `NotLockedMemoryError.Backend` is the backend name the handle reported |

A command-line process is not a transport in this sense; `cmd/luks2` is
documented in [cli.md](cli.md).
