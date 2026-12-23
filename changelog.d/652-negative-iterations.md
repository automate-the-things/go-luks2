### Fixed

- **`KDFParams.Validate` refuses a negative `Iterations` as
  `ErrInvalidArgument` (#652).** It returned `ErrKeyslotNotFound`; it now
  returns a `*KDFCostError` naming the PBKDF2 iteration count, as the
  keyslots documentation states and as the Argon2 costs already did.
