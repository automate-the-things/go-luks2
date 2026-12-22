### Fixed

- **Per-push alpha releases are signed, ordered and retried (#637).** The tag
  is signed keyless with a pinned, checksum-verified Sigstore gitsign under the
  workflow's OIDC identity and verified before it is pushed; a version goes only
  to a commit that descends from the highest tag's commit, so versions follow
  main's commit order; a per-push alpha tag with no GitHub release is
  dispatched again instead of skipped; and a dispatched final or rc release is
  no longer marked a pre-release.
