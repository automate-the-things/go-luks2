### Fixed

- **keyslots**: `Enroll` refuses a bad `Hash`, `IterTime`, `Iterations` or `Priority` before it asks the credential provider. ([#652](../../issues/652))
- **keyslots**: `KDFParams.Validate` refuses what the keyslot calls refuse: an unsupported PBKDF2 `Hash` or SHA-1, a count under 1000 or over 100,000,000, and an `IterTime` that is negative or over 600 s. The CLI reports these before the prompt. ([#652](../../issues/652))
- **keyslots**: A negative `Iterations` is refused with `ErrInvalidArgument` and a `*KDFCostError` instead of `ErrKeyslotNotFound`. ([#652](../../issues/652))
- **keyslots**: A positive `IterTime` under one millisecond is a 1 ms target. It used to select the 2 s default. ([#652](../../issues/652))
- **keyslots**: a `ChangeKeyslot` that is rolled back restores the keyslot's old priority with its old key material. ([#698](../../issues/698))
- **keyslots**: a keyslot whose on-disk priority is a number LUKS2 does not define reads as `PriorityNormal`, not as `PriorityDefault` or an undeclared value. ([#698](../../issues/698))
