### Fixed

- **header**: `RestorePrimaryHeader` and `ReplacePrimaryHeader` return `ErrNoSpace` when the metadata does not fit in the header area, as every other header write does. ([#698](../../issues/698))
