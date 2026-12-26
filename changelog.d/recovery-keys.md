### Fixed

- **recovery-keys**: A failed `--output` save in `recovery generate` or `recovery add` removes the partial file, so the next try is not refused. A file that was already there is still refused and never touched. ([#652](../../issues/652))
