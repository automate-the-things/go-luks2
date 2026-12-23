### Fixed

- **`make api-dump` prints the exported API of every `pkg/` package and exits 0
  (#599).** It ended in an error because it also ran the dump tool on the
  `luks2` command, a main package with no exported API. The command's verbs
  and flags stay gated by `make api-diff` through its golden tests.
