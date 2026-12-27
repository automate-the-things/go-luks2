### Fixed

- **filesystems**: when `Make` creates a ZFS pool but not its dataset, the error says that the pool was created and is still on the device. `errors.As` still finds the `*CommandError`. ([#698](../../issues/698))
- **filesystems**: canceling a `Make`, `Check` or `Repair` no longer signals a process group number after that group has exited, when it could belong to another program. ([#698](../../issues/698))
