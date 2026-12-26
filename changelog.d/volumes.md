### Fixed

- **volumes**: `FormatParams.Validate` names the field and the value it refuses, in the `Detail` of the `*Error`, for `KeySize`, `SectorSize` and `MetadataSize`. It also checks `Hash`, which only `Format` did. ([#652](../../issues/652))
- **volumes**: `luks2 unmount` accepts a relative mountpoint, resolved against the working directory as `luks2 mount` resolves it. ([#698](../../issues/698))
