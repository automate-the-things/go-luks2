# Header — API

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

The Go API, embedded transport only. go-luks2 is an embedded Go
library; it has no REST, gRPC, QUIC, MCP or Unix-socket transport.

| Capability | Embedded (Go call) |
|---|---|
| Read the current header (the primary, or the secondary when the primary is damaged or older) | `(*Volume).Header(ctx) (*Header, error)` |
| Read the secondary header (fails when the secondary copy is invalid, even if the primary is valid) | `(*Volume).SecondaryHeader(ctx) (*Header, error)` |
| Rebuild the primary from the secondary; refused with `ErrPrimaryHeaderCurrent` when the primary is intact and at least as new | `(*Volume).RestorePrimaryHeader(ctx) error` |
| Rebuild the primary from the secondary without that refusal | `(*Volume).ReplacePrimaryHeader(ctx) error` |
| Read a header's fields | `*Header`: `UUID`, `Label`, `Subsystem`, `SequenceID`, `Size`, `Offset`, `Keyslots`, `Segments`, `Tokens`, `Requirements`, `Dropped`, `MarshalJSON`; `Segment` (its `Size` is the constant `SizeDynamic` for a `dynamic` size); `DroppedEntry` and its `String` |
| Errors | `ErrInvalidHeader`, `ErrNotLUKS2`, `ErrUnsupported`, `ErrUnsupportedRequirement`, `ErrPrimaryHeaderCurrent`, `ErrNoSpace`, `ErrDeviceInUse`, `ErrReadOnly`, `ErrClosed`, `ErrInvalidArgument`, `ErrIO`, `LockTimeoutError` ([engineering.md](engineering.md#error-semantics)) |
| Read which requirement refused an unlock, activation or write | `errors.As(err, &lerr)` with `lerr *luks2.Error`: `Kind` is `ErrUnsupportedRequirement`, `Detail` names the requirement and the mandatory set; no named requirement type is exported (`TestUnsupportedRequirementIsReadableFromLuks2Error`); the same holds when a write meets the requirement while repairing an older header copy, with the read failure's `ErrIO` still reachable through `errors.Is` (`TestUnsupportedRequirementFoundWhileRepairingAStaleCopy`); a requirement that stops `MigrateToFIPS` keeps the migration's `Kind` `ErrFIPSMigration`, with the requirement in `Detail` and reachable through `errors.Is` (`TestRequirementThatStopsMigrationKeepsTheMigrationKind`) |
| Probe for LUKS2 | `luks2.Open`, then `(*Volume).Header(ctx)`: `ErrNotLUKS2` for a header of another LUKS version, such as LUKS1, `ErrInvalidHeader` when neither copy is a valid LUKS2 header |

No request/response schema, status code mapping or `scp` permission applies.
See [volumes/api.md](../volumes/api.md) for the general Layer 0 statement
this folder inherits.
