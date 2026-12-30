# Header — CLI

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

```
luks2 header show      <device>
luks2 header secondary <device>
luks2 header restore   [--batch-mode | --yes] [--force] <device>
luks2 isluks [--luks2] [-v|--verbose] <device>
```

A LUKS2 container has two header copies, written together on every change.
Layout: [architecture.md](architecture.md#layout). The verbs are in
`internal/cli/header.go` (`header`) and `internal/cli/volume.go` (`isluks`).

| Verb | Flag | Type | Default | Meaning |
|---|---|---|---|---|
| `header restore` | `--batch-mode` | bool | false | Skip the `YES` question |
| `header restore` | `--yes` | bool | false | Same as `--batch-mode` |
| `header restore` | `--force` | bool | false | Restore over an intact primary that is not older |
| `isluks` | `--luks2` | bool | false | Answer yes only for a valid LUKS2 header |
| `isluks` | `-v`, `--verbose` | bool | false | Print the reason for a no on stderr |

`header show` and `header secondary` take no flags. An option given in place of
`<device>` is a usage error (exit 1).

## show and secondary

```
$ luks2 header show /srv/data.luks
Primary header: /srv/data.luks
===========================================================
Version:        LUKS2
UUID:           856e75eb-57d5-488e-984b-29344ad7a7d7
Label:          backup
Subsystem:
Header size:    16384 bytes
Header offset:  0
Checksum algo:  sha256
Sequence ID:    7

Keyslots:       2
Tokens:         1
Segments:       1
```

Both open the device read-only. `show` prints the current copy (the one
`(*Volume).Header` returns), labeled and offset as the copy it is: normally
the primary at offset 0, but when the primary is damaged or older it prints
the secondary, labeled `Secondary` with its own offset, and says so on stderr.
`secondary` always prints the second copy, whose header offset equals the
header size. The copy with the higher sequence ID was written last; if the
secondary is ahead, the primary is stale.

When the header holds entries written as JSON `null`, both print a
`WARNING` on stderr listing them: they are ignored, and the next command that
writes the header removes them for good. Back the header up first.

## restore

Rebuilds the primary copy from the secondary, after you type `YES`
(`--batch-mode` or `--yes` skips the question; any other answer, end of input
or a read error exits 1). The secondary is validated first. Restore is refused
when the primary is intact and its sequence ID is not lower than the
secondary's, since that would roll the volume back: a passphrase removed since
may open it again. The refusal prints `Pass --force to roll back anyway.` on
stderr. `--force` restores anyway; it still asks for `YES` unless
`--batch-mode` or `--yes` is given. A block device that is mounted, mapped or
held open exclusively is refused with exit status 5: close the volume first.
Keep a backup:

```bash
sudo cryptsetup luksHeaderBackup /dev/sdb1 --header-backup-file /root/sdb1.header
sudo luks2 header restore /dev/sdb1
sudo luks2 header restore --yes --force /dev/sdb1
```

## isluks

Exit 0 if the device holds a readable LUKS header, 1 otherwise, like
`cryptsetup isLuks`. Without `--luks2` a LUKS1 header also counts; `--luks2`
requires a LUKS2 header that passes validation. This is not a
magic-only check: a LUKS2 header that fails validation, or a
metadata lock that cannot be taken, is also 1. A device that cannot be opened
or read is 1 too. The answer, `<device> is a LUKS device` or
`<device> is not a LUKS device` (`LUKS2` with `--luks2`), goes to stdout.
With `-v` or `--verbose` the reason for a no is printed on stderr, as
`cryptsetup isLuks -v` does; the exit status is the same. `isluks` never exits
2 to 5; see [exit status](../volumes/cli.md#exit-status).

```bash
if sudo luks2 isluks --luks2 /dev/sdb1; then sudo luks2 open /dev/sdb1 backup; fi
```
