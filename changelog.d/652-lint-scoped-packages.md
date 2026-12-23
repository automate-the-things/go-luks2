### Fixed

- **`make lint` accepts a `GO_LINT_PKGS` selection that names packages built
  only under `GO_BUILD_TAGS` (#652).** The untagged golangci-lint pass now reads
  only the selected packages that have a Go file without build tags and names
  the ones it skips; the tagged pass still reads the whole selection. A scoped
  pull request whose changes reach the integration tests no longer fails lint
  with "build constraints exclude all Go files". An unknown package or one that
  does not parse still fails the target, and an empty `GO_LINT_PKGS` lints as
  before.
