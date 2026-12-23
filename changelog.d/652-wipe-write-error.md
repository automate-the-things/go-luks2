### Changed

- **A failed write during `wipe.Sanitize` names the pass and how far it got
  (#652).** The error's detail now reads `write wipe pass N of M on <path>:
  X of Y bytes written`, as the sync and cancellation errors already did, so
  an operator knows which pass failed and how much of it reached the device.
