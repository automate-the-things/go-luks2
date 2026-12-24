### Fixed

- **loop-devices**: When the kernel refuses a request in `loop.Attach` or `Device.Detach`, the error matches the system cause, such as `unix.EBUSY`, as well as `ErrIO`. ([#652](../../issues/652))
