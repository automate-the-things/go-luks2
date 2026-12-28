### Fixed

- **tokens**: `token show`, `token remove` and `token exists` refuse an option given in place of the device as a usage error (exit 1) instead of taking it as a path. ([#652](../../issues/652))
- **tokens**: `token list`, `token free` and `token count` refuse an option given in place of the device as a usage error (exit 1) instead of taking it as a path. ([#652](../../issues/652))
- **tokens**: a `keyprovider.Command` helper that fails as its context ends reports the context error, with the helper's failure as the cause. ([#698](../../issues/698))
- **tokens**: `Token.UnmarshalJSON` refuses JSON `null` with `ErrInvalidHeader`, as it does any other input that is not an object. ([#652](../../issues/652))
