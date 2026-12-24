### Fixed

- **volumes**: `FormatParams.Validate` names the field and the value it refuses, in the `Detail` of the `*Error`, for `KeySize`, `SectorSize` and `MetadataSize`. It also checks `Hash`, which only `Format` did. ([#652](../../issues/652))
