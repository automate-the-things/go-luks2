### Added

- **release**: Every push to `main` that CI passes is published as an `-alpha` pre-release, with versions in commit order; a commit already tagged, not descended from the highest tag, or dropped for a newer pending run gets no alpha of its own and is contained in a later one. ([#635](../../issues/635), [#637](../../issues/637))
- **release**: The tag of a per-push alpha is signed keyless with Sigstore gitsign and verified before it is pushed. ([#637](../../issues/637))

### Changed

- **release**: The GitHub release of every tag with a suffix (`-alpha`, `-rc.N`) is marked as a pre-release, whoever pushed the tag. The release of a candidate (`-rc.N`) is a draft until the candidate is checked and published. ([#533](../../issues/533))
