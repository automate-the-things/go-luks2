# Header — user guide

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

Prerequisites: a LUKS2 device or container file. On a container file you
own, inspecting and restoring the header need no root; a block device needs
root. Backing a header up needs `cryptsetup`, which `luks2` itself does not.

## Check whether a device is a LUKS2 container

```bash
if sudo luks2 isluks --luks2 /dev/sdb1; then sudo luks2 open /dev/sdb1 backup; fi
```

## Look at what a header says, without unlocking

```bash
sudo luks2 header show /srv/data.luks
```

This parses the header only; it does not try any passphrase. For a passphrase
check, use [testkey](../keyslots/cli.md#testkey).

## Recover from a damaged primary header

Close the volume first: `restore` refuses a block device that is in use.
Always keep a backup before attempting a repair:

```bash
sudo cryptsetup luksHeaderBackup /dev/sdb1 --header-backup-file /root/sdb1.header
sudo luks2 header restore /dev/sdb1
```

`restore` refuses if the primary is already current, to avoid rolling the
volume back to a state where a since-removed passphrase would work again. If
you are certain you want that anyway, add `--force`. Add `--yes` to skip the
`YES` question in a script.

## Back up and restore the whole header

`luks2` has no header-backup command; use `cryptsetup`, and close the volume
before a restore:

```bash
sudo cryptsetup luksHeaderBackup /dev/sdb1 --header-backup-file /root/sdb1.header
sudo cryptsetup luksHeaderRestore /dev/sdb1 --header-backup-file /root/sdb1.header
```

Take a new backup after every keyslot change, under a new file name:
`luksHeaderBackup` refuses a file that already exists. Restoring an old one brings
removed passphrases back. A backup from before a key rotation holds the old
key and cannot read the data; destroy it.

A header backup holds the keyslots and none of your data. Back the files up
separately, from the mounted volume.

## Troubleshooting

| Symptom | Likely cause | Next step |
|---|---|---|
| `header show` prints `Secondary header:` and a stderr note | The primary copy is damaged, missing or older; `header show` prints the current valid copy, here the secondary | `header restore` to rebuild the primary from it |
| `header restore` refuses without `--force` | The primary header's sequence ID is not lower than the secondary's | Confirm you actually want a rollback before adding `--force` |
| `header restore` exits 5 | The block device is mounted, mapped or held open exclusively, or another process holds its lock | Close the volume, or wait for the other command, and run it again |
| `header show` prints `WARNING: ... written as JSON null` | The header holds `null` entries; they are ignored, and the next write removes them | Back the header up with `cryptsetup luksHeaderBackup` before any change |
| `isluks` exits 1 on a device you believe is LUKS2 | Either it genuinely is not, its header fails validation, or it cannot be read (permissions, wrong path, lock) | `isluks --verbose` prints the reason on stderr. `isluks` without `--luks2` also accepts LUKS1 |
