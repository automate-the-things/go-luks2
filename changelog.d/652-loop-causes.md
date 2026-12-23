### Fixed

- **A failed loop device request keeps its system error (#652).** When the
  kernel refuses `LOOP_CTL_GET_FREE` in `loop.Attach` or `LOOP_CLR_FD` in
  `Device.Detach`, the error still matches `ErrIO` and now also matches the
  cause, such as `unix.EBUSY`, with `errors.Is`. The message is unchanged, and
  `Attach` still retries only a device lost to another caller.
