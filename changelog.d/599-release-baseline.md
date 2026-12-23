### Added

- **The upgrade test starts from `v1.0.19-alpha`, with a PBKDF2 and an
  Argon2id volume, and a check says when that baseline must move (#599).**
  A change to the header this library writes now fails the tests unless it is
  recorded, and a recorded change must be followed by a new baseline before
  the next release cut by hand. `make release-images` writes both volumes.
