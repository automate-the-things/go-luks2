# dm-crypt activation — CLI

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

`open`, `close` and `create` (on a file, or with `--integrity`) reach
`pkg/dmcrypt`: `open` calls `dmcrypt.Activate`, `close` calls `dmcrypt.Lookup`
and then `dmcrypt.Deactivate`, and `create` opens a new file volume as
`luks-auto` or zeroes an `--integrity` volume's data area through the mapping. The command syntax, key input and the rest
of the verb set are documented once, in [volumes/cli.md](../volumes/cli.md);
this file states what those three verbs add from the activation side and does
not repeat the flag tables. `luks2 mount` also calls `dmcrypt.Lookup` to find
the mapping it mounts; it is documented in volumes/cli.md.

There is no verb for `Lookup`, `CheckKeyring` or `ValidateName`. `open` and
`close` do not check a name themselves: `Activate`, `Lookup` and `Deactivate`
run `ValidateName` before they touch device-mapper.

Transport: embedded only. There is no server mode and no `--local` flag.

## open

```
luks2 open [--key-file <path>] <device> <name>
```

Unlocks `<device>` and creates `/dev/mapper/<name>`.

| Argument or flag | Type | Required | Meaning |
|---|---|---|---|
| `<device>` | path | yes | A block device or loop device; a file must be attached to a loop device first |
| `<name>` | string | yes | The mapping name; the rules are below |
| `--key-file <path>` | path | no | Read the passphrase from a file, or `-` for standard input; see [key input](../volumes/cli.md#key-input) |

`<name>` starts with a letter or digit, continues with letters, digits and
`_ . + -`, and is at most 127 bytes (123 for a volume made with
`--integrity`). `.`, `..` and `control` are refused. A
bad name exits 1 with `invalid device-mapper mapping name`. The check runs
in `Activate`, so the passphrase is read and the volume unlocked first; no
mapping is created.

Needs root: creating a mapping is a device-mapper operation. The volume key
reaches dm-crypt through the kernel keyring and never through the command line
or the table; a container needs a seccomp profile allowing the keyring
syscalls.

Exit status per [the exit-status table](../volumes/cli.md#exit-status), with
the error on stderr. From activation: a name already in use (`ErrActive`)
exits 5; `ErrInvalidName`, `ErrStillLive`, `ErrNodeUnverified` and the
keyring errors exit 1 (when `ErrStillLive` or a failed key release is
reported together with the failure that caused the cleanup, that failure's
status applies if it is not 1); a wrong key and a missing privilege
(`ErrPermissionDenied`) exit 2; a dm-integrity superblock that does not match
the header (`luks2.ErrInvalidHeader`) exits 4.

```bash
sudo luks2 open /dev/sdb1 backup
sudo luks2 open --key-file /etc/luks/backup.key /dev/sdb1 backup
```

### Failures that come from activation

| Message contains | Error | Exit | Meaning |
|---|---|---|---|
| `invalid device-mapper mapping name` | `ErrInvalidName` | 1 | The name breaks the rules above |
| `mapping is already active` | `ErrActive` | 5 | `<name>` is in use; close it or pick another |
| `could not` … `keyring` | `*KeyringError` (`ErrKeyringUnavailable` family) | 1 | The keyring syscalls are blocked, unsupported, out of quota or failed for another reason; the message names the step that failed and the remedy |
| `kernel keyring entry already exists`, `could not be released` | `ErrKeyringEntryExists`, `ErrKeyringKeyNotReleased` | 1 | A key is, or may be, still in the keyring; follow [kernel-keyring/cli.md](../kernel-keyring/cli.md) |
| `may still be live` | `ErrStillLive` | 1 | The open failed and the cleanup could not confirm the removal; run `sudo luks2 close <name>` on the device the message names (`<name>`, or `<name>_dif` for a volume made with `--integrity`), even where it says `dmcrypt.Deactivate`; if it says the device could not be inspected, check first with `dmsetup info <name>` |
| `no device node verifiably names` | `ErrNodeUnverified` | 1 | The device node could not be confirmed; the mapping was rolled back |
| `master key verification failed` | `luks2.ErrWrongKey` | 2 | The key does not verify against the header |
| `permission denied` | `dmcrypt.ErrPermissionDenied` | 2 | The process lacks the privilege for device-mapper; run as root. A refused keyring is `ErrKeyringBlocked` (CLI exit 1) |

The messages for failures that come from reading the header or trying
keyslots (`no valid keyslots`, `mandatory requirement`, `select the segment to
activate` and the others) are in
[volumes/cli.md](../volumes/cli.md#failures).

## close

```
luks2 close <name>
```

Removes `/dev/mapper/<name>`. It does not detach a loop device.

| Argument | Type | Required | Meaning |
|---|---|---|---|
| `<name>` | string | yes | The mapping to close |

Exit status per [the exit-status table](../volumes/cli.md#exit-status). A
mapping that is held open (`ErrBusy`) exits 5; `ErrNotActive`,
`ErrInvalidName` and `ErrStillLive` exit 1. `ErrStillLive` means `<name>` is
closed but its `<name>_dif` device (volumes made with `--integrity`) could not
be removed; run `sudo luks2 close <name>_dif`, or the `dmsetup remove <name>_dif`
the message gives.

```bash
sudo luks2 unmount /mnt/backup
sudo luks2 close backup
```

Behavior that comes from `Lookup` and `Deactivate`:

- A name with no mapping fails with `mapping is not active`
  (`dmcrypt.ErrNotActive`) and exits 1. Closing twice exits 1 the second time.
- A target something holds open is retried for 3 seconds, then fails with
  `device-mapper target is held open` (`dmcrypt.ErrBusy`, exit 5) and hints for finding the holder
  (`lsof`, `mount`, `dmsetup info -c`) and for deferring the removal
  (`dmsetup remove --deferred`).
- If the mapping was removed or replaced during the retries, `close` does not
  touch the replacement. An `--integrity` volume's `<name>_dif` is not removed
  in that case.

`close` itself also refuses while a filesystem on the mapping is mounted; that
check is the CLI's and is described in volumes/cli.md.
