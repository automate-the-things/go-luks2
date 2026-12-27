# Loop devices — API

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

The Go API, embedded transport only. go-luks2 is an embedded Go
library; it has no REST, gRPC, QUIC, MCP or Unix-socket transport.

| Capability | Embedded (Go call) |
|---|---|
| Attach a file | `loop.Attach(ctx, file) (*loop.Device, error)` |
| Find the device backing a file | `loop.Find(ctx, file) (*loop.Device, error)` |
| Get a handle for `/dev/loopN` | `loop.Lookup(ctx, path) (*loop.Device, error)` |
| Device node | `(*loop.Device).Path() string` |
| Backing file | `(*loop.Device).BackingFile() string` |
| Detach and wait | `(*loop.Device).Detach(ctx) (loop.DetachState, error)` |
| How the release completed | `loop.DetachState`: `loop.Released`, or `loop.Deferred` (a success: the kernel defers the release while the device is held open) |
| Inspect a failure | `errors.As` to `*loop.Error` (alias of the module error shape): fields `Op`, `Path`, `Kind`, `Detail` and `Err`, methods `Error() string` and `Unwrap() []error` |
| Match a failure | `errors.Is` against `loop.ErrNotFound`, `ErrNodeAbsent`, `ErrDetachIncomplete`, `ErrDeviceReassigned`, `ErrPermissionDenied` |

The checked listing of this surface is `test/tools/apidump/surface/loop.tsv`
(`make api-diff`). Errors and their meaning are in
[engineering.md](engineering.md#error-semantics). The transport statement is
the one in [volumes/api.md](../volumes/api.md).
