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
| Key rotation | `(*Volume).Reencrypt(ctx, key, ReencryptParams)`, `(*Volume).ResumeReencrypt(ctx, pass, ReencryptParams)`, each returning the new `*Key`; `ReencryptKeyslot` (name every keyslot of the old key, with its credential), `ReencryptProgress`; resilience `ReencryptResilienceJournal` (default), `ReencryptResilienceChecksum` (a fresh run is refused with `ErrUnsupported`; a run another tool started is resumed), `ReencryptResilienceNone` (a crash inside a hot zone loses that zone's data). Without `ReencryptParams.Mapping` the volume must be inactive: an active one is refused with `ErrDeviceInUse`. With it, both calls rotate an open, mounted volume over that mapping ([rotating an open volume](#rotating-an-open-volume)). A data segment with integrity is refused with `ErrUnsupported` before any header write. An interrupted run leaves the volume refusing `Unlock` with `ErrUnsupportedRequirement` until `ResumeReencrypt` finishes it ([errors and recovery](engineering.md#offline-reencryption-data-path)) |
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

## Rotating an open volume

`ReencryptParams.Mapping` names the volume's active mapping, as
`dmcrypt.Activate` takes it. `Reencrypt` and `ResumeReencrypt` then replace the
key while the volume stays open and mounted. An empty `Mapping` rotates an
inactive volume.

```go
import (
	_ "github.com/jeremyhahn/go-luks2/pkg/dmcrypt" // registers the driver
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

newKey, err := v.Reencrypt(ctx, key, luks2.ReencryptParams{
	Mapping:  "data",
	Keyslots: []luks2.ReencryptKeyslot{{Slot: 0, Pass: pass}},
})
```

Two conditions of use are the caller's to meet, since the library cannot fully
check them:

- Nothing but the volume's own mapping uses the backing device during the run.
  Another holder found at the start or at a hot zone is refused, but one that
  opens the device between two checks is not seen.
- For a checksum run cryptsetup started, the device writes each 512-byte sector
  whole. A sector torn by a power cut matches no checksum.

Each refusal below comes before anything is written:

| Error | Returned when |
|---|---|
| `ErrUnsupported` | `pkg/dmcrypt` is not imported, the resilience is `none`, or the segment has a fixed length shorter than the device |
| `dmcrypt.ErrInvalidName` | `dmcrypt.Activate` would refuse the name |
| `dmcrypt.ErrNotActive` | No mapping has the name |
| `ErrInvalidArgument` | The mapping is another volume's, is read-only, or its table is not the volume's data segment |
| `dmcrypt.ErrBusy` | Another device is stacked on the backing device, the mapping has a pending table, or it is suspended before a fresh run |

A failure or a crash after a hot zone's data write leaves the mapping suspended,
and I/O to the volume waits until `ResumeReencrypt` with the same `Mapping`
recovers the zone and resumes the mapping. If the mapping is gone, as after a
power cut, resume with an empty `Mapping`. Do not change to cryptsetup, or from
it, while the filesystem is mounted: a run changes tools only on an inactive
volume.

A command-line process is not a transport in this sense; `cmd/luks2` is
documented in [cli.md](cli.md).
