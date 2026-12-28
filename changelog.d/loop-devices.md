### Fixed

- **loop-devices**: When the kernel refuses a request in `loop.Attach` or `Device.Detach`, the error matches the system cause, such as `unix.EBUSY`, as well as `ErrIO`. ([#652](../../issues/652))
- **loop-devices**: `Find`, `Lookup` and `Device.Detach` report an unreadable `backing_file` or `/sys/block` as `ErrIO`. The error still matches the system cause. ([#652](../../issues/652))
