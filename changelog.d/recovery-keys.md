### Fixed

- **recovery-keys**: `recovery verify` reports a typed or piped line of only spaces as an invalid recovery key (exit 2) instead of a protected-memory failure (exit 3). ([#652](../../issues/652))
- **recovery-keys**: A failed `--output` save in `recovery generate` or `recovery add` removes the partial file, so the next try is not refused. A file that was already there is still refused and never touched. ([#652](../../issues/652))
