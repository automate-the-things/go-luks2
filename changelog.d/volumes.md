### Fixed

- **volumes**: `FormatParams.Validate` names the field and the value it refuses, in the `Detail` of the `*Error`, for `KeySize`, `SectorSize` and `MetadataSize`. It also checks `Hash`, which only `Format` did. ([#652](../../issues/652))
- **volumes**: `luks2 unmount` accepts a relative mountpoint, resolved against the working directory as `luks2 mount` resolves it. ([#698](../../issues/698))
- **volumes**: the label prompt of `luks2 create` keeps the whole line, so a label may contain spaces, and a label that cannot be read stops the command instead of leaving the volume unlabeled. ([#698](../../issues/698))
