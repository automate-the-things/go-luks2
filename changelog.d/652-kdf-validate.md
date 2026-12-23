### Fixed

- **`Enroll` refuses a bad `KeyslotParams` before it asks the provider (#652).**
  An unsupported `Hash`, an `IterTime` or `Iterations` out of range and an
  invalid `Priority` were only found after `KeyProvider.Passphrase` had run,
  which can mean a touch or a network call.
- **`KDFParams.Validate` refuses what the keyslot calls refuse (#652).** It
  accepted an unsupported PBKDF2 `Hash`, SHA-1 outside FIPS mode, a count under
  1000 or over 100,000,000 and an `IterTime` that is negative or over 600 s. It
  still accepts a count from 1000 up to the hash's floor, which
  `AddRecoveryKey` takes. The CLI now reports these before the prompt.
- **A positive `IterTime` under one millisecond is a 1 ms target (#652).** It
  was rounded to zero, which selected the 2 s default, and a negative one under
  a millisecond was accepted the same way; it is now refused.
- **`FormatParams.Validate` names the field and the value it refuses (#652).** A
  bad `KeySize`, `SectorSize` or `MetadataSize` is an `*Error` whose `Detail`
  says which field, what it held and what it may hold. It also judges `Hash`,
  which only `Format` did.
