### Fixed

- **filesystems**: when `Make` creates a ZFS pool but not its dataset, the error says that the pool was created and is still on the device. `errors.As` still finds the `*CommandError`. ([#698](../../issues/698))
- **filesystems**: canceling a `Make`, `Check` or `Repair` no longer signals a process group number after that group has exited, when it could belong to another program. ([#698](../../issues/698))
- **filesystems**: `luks2 mount` and `luks2 unmount` resolve symlinks in the mountpoint, so a symlink to a mounted directory is refused by `mount` and unmounted by `unmount`. ([#652](../../issues/652))
- **filesystems**: `Detect` and `luks2 mount` no longer advise making a filesystem when `blkid` identifies none: the device may carry more than one signature and hold data. List them with `wipefs --no-act`, or name the type. ([#652](../../issues/652))
