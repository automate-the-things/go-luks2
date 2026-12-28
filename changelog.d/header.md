### Fixed

- **header**: `header show` and `header secondary` refuse an option given in place of the device as a usage error (exit 1) instead of taking it as a path. ([#652](../../issues/652))
- **header**: `RestorePrimaryHeader` and `ReplacePrimaryHeader` return `ErrNoSpace` when the metadata does not fit in the header area, as every other header write does. ([#698](../../issues/698))
