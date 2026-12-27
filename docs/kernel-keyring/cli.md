# Kernel keyring — CLI

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

No verb of its own: the keyring is exercised by `luks2 open`, and by
`luks2 create` when it is given a file, which opens the new volume as
`luks-auto`, or with `--integrity` on a block device. There is no preflight verb; `CheckKeyring` is a library call
([api.md](api.md)).

Flags, arguments and exit codes for both verbs are in
[volumes/cli.md](../volumes/cli.md#open). What this feature adds to them is the
failure a keyring problem produces. Each one exits with status 1:

| Message contains | Meaning | Fix |
|---|---|---|
| `could not` … `keyring` | The keyring syscalls are blocked, unsupported, over quota or refused. The message ends with the remedy for the specific cause. | See [user.md](user.md#troubleshooting). |
| `kernel keyring entry already exists` | A key from an earlier run is still in the keyring under this volume's description. | Run the `keyctl unlink` command the message prints, then retry. |
| `could not be released` | The key could not be confirmed removed from the keyring. | Run the `keyctl show` and `keyctl unlink` commands the message prints. |

```bash
sudo luks2 open /dev/sdb1 backup
```

Inside a container, the run needs a seccomp profile that allows `add_key`,
`keyctl` and `request_key`.
