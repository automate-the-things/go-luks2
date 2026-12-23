### Fixed

- **The per-push release waits for the transparency log before it gives up
  on the tag's signature (#652).** `git verify-tag` checks the gitsign
  signature against the public Rekor log, which may not return a new entry at
  once; the check is now retried with growing waits, about two minutes in
  all. The tag is still signed once and never pushed unless the check passes.
