### Fixed

- **volumes**: `info` refuses an option given in place of the device as a usage error (exit 1) instead of taking it as a path. ([#652](../../issues/652))
- **volumes**: `close` and `unmount` refuse an option given in place of the name or the mountpoint as a usage error (exit 1) instead of looking it up. ([#652](../../issues/652))
- **volumes**: an error about a command-line option names the option as it was typed (`-t`, not `--t`). ([#652](../../issues/652))
- **volumes**: `FormatParams.Validate` names the field and the value it refuses, in the `Detail` of the `*Error`, for `KeySize`, `SectorSize` and `MetadataSize`. It also checks `Hash`, which only `Format` did. ([#652](../../issues/652))
- **volumes**: `luks2 unmount` accepts a relative mountpoint, resolved against the working directory as `luks2 mount` resolves it. ([#698](../../issues/698))
- **volumes**: the label prompt of `luks2 create` keeps the whole line, so a label may contain spaces, and a label that cannot be read stops the command instead of leaving the volume unlabeled. ([#698](../../issues/698))
- **volumes**: when `luks2 create` formats a file but cannot attach or open it, it prints every step that is left, with the commands to attach the loop device, open the volume and make the chosen filesystem. ([#652](../../issues/652))
- **volumes**: the refusal to unlock a volume in reencryption names `ResumeReencrypt` as well as the cryptsetup command, when this library can continue the run. ([#652](../../issues/652))
