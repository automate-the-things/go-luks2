### Added

- **`docs/licence-allowlist` lists the licences a dependency may carry (#633).**
  The `sbom` feature is planned: every release will publish a signed CycloneDX
  SBOM per artifact, and every PR will check each resolved dependency's
  licence against this list.
