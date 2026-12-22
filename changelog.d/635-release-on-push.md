### Added

- **An -alpha pre-release for every push to main that CI passes (#635).** The
  new `release-on-push.yml` workflow tags the commit with the next alpha (the
  highest `v*` tag's PATCH + 1, as `vX.Y.Z-alpha`) and dispatches
  `release.yml` on it. A commit a hand-cut tag already names is not tagged
  again, and an existing tag is never moved. `release.yml` now accepts
  `workflow_dispatch`: a dispatched `-alpha` tag must not be below `VERSION`
  rather than equal to it, is published as a pre-release, and gets a fixed
  note when `CHANGELOG.md` has no section for it. A pushed tag releases
  exactly as before.
