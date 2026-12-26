### Added

- **release**: Every push to `main` that CI passes is published as an `-alpha` pre-release, with versions in commit order. ([#635](../../issues/635), [#637](../../issues/637))
- **release**: The tag of a per-push alpha is signed keyless with Sigstore gitsign and verified before it is pushed. ([#637](../../issues/637))
