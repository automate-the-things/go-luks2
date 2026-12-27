# Wipe — API

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

The Go API, embedded transport only. go-luks2 is an embedded Go
library; it has no REST, gRPC, QUIC, MCP or Unix-socket transport.

| Capability | Embedded (Go call) |
|---|---|
| Header-only crypto-erase | `(*luks2.Volume).Erase(ctx) error` (`pkg/luks2/erase.go`) |
| Full-device sanitize | `wipe.Sanitize(ctx, path, wipe.Params) error` (`pkg/wipe/sanitize.go`) |
| Overwrite one keyslot area with random data | `(*luks2.Volume).RemoveKeyslot(ctx, slot) error` (`pkg/luks2/keyslot_v2.go`) |

Crypto-erase and full-device sanitization are two separate calls; neither
takes a mode flag that selects the other. `Erase` on a volume opened with
`luks2.WithReadOnly()` returns `luks2.ErrReadOnly` and touches nothing.

## `pkg/wipe` identifiers

| Identifier | Meaning |
|---|---|
| `Sanitize(ctx context.Context, path string, p Params) error` | Overwrite the whole device, syncing after each pass, then verify and discard if asked |
| `Params` (`Standard`, `Patterns`, `Verify`, `Discard`, `Progress`) | What `Sanitize` writes; the zero value is one `Zeros` pass |
| `Progress` (`Pass`, `Passes`, `Written`, `Total`, `Pattern`, `Verifying`) | Reported to `Params.Progress` after every chunk; verification reports `Pass` and `Passes` both as the number of write passes plus one |
| `Pattern`, `Zeros`, `Ones`, `Random`, `(Pattern).String()` | One pass's content: 0x00, 0xFF, or an AES-256-CTR stream under a fresh key |
| `Standard`, `NoStandard`, `DoD3Pass`, `DoD7Pass`, `NIST`, `(Standard).String()`, `(Standard).Patterns()` | A fixed pass sequence; it overrides `Params.Patterns` |
| `VerifyMode`, `VerifyDefault`, `VerifyAlways`, `VerifyNever` | Read-back verification: the standard's default (on for `DoD3Pass` and `DoD7Pass`), always, never |
| `ErrVerification` | The medium does not hold what the last pass wrote |
| `ErrDeviceInUse`, `ErrDeviceChanged`, `ErrPermissionDenied`, `ErrLockContended`, `LockTimeoutError` | The device is held, was replaced, may not be opened, or its lock is taken |
| `Error` | The typed error every failure is (`errors.Is` against the sentinels above and `pkg/luks2`'s `ErrInvalidArgument`, `ErrUnsupported`, `ErrDeviceNotFound` and `ErrIO`) |

An unknown `Standard` or `Pattern` value fails with
`luks2.ErrInvalidArgument` before the device is opened. `ErrDeviceInUse`,
`ErrDeviceChanged`, `ErrPermissionDenied` and `ErrLockContended` are the same
values as `pkg/luks2`'s of the same name, so `errors.Is` matches either.
`ErrVerification` exists only in `pkg/wipe`.

No request/response schema, status code mapping or `scp` permission applies.
See [volumes/api.md](../volumes/api.md) for the transport statement this
folder inherits.
