### Fixed

- **header**: `header show` and `header secondary` refuse an option given in place of the device as a usage error (exit 1) instead of taking it as a path. ([#652](../../issues/652))
- **header**: `RestorePrimaryHeader` and `ReplacePrimaryHeader` return `ErrNoSpace` when the metadata does not fit in the header area, as every other header write does. ([#698](../../issues/698))
- **header**: a header rewrite keeps top-level metadata members this library does not know, where it dropped them before. ([#652](../../issues/652))
- **header**: a reencryption writes `<`, `>` and `&` in metadata members this library does not know as they were, where it rewrote them as `\u003c`, `\u003e` and `\u0026`. ([#652](../../issues/652))
