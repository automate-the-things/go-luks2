# Wipe — CLI

> **Status: NORMATIVE** · Last verified: 2026-12-27 against da60691e
> Conflicts with this document are defects. Fix them here first.

```
luks2 wipe [--full] [--passes <n>] [--random] [--standard nist|dod3|dod7]
           [--verify | --no-verify] [--trim] [--batch-mode | --yes] <device>
```

Options may come before or after `<device>`. A relative path is resolved
against the working directory. With no device, or more than one, the usage
text is printed to standard output,
`usage: wipe: want exactly one device path` to standard error, and the command
exits 1.

| Option | Type | Default | Effect |
|---|---|---|---|
| `--full` | bool | off | Overwrite the whole device, not just the header |
| `--passes <n>` | integer | `1` | Passes of the full overwrite, 1 to 100 |
| `--random` | bool | off | Random data instead of zeros |
| `--standard <name>` | `nist`, `dod3` or `dod7` | none | A fixed pass sequence; overrides `--passes` and `--random` |
| `--verify` | bool | off (on for `dod3` and `dod7`) | Read the device back and compare it with the final pass |
| `--no-verify` | bool | off | Turn verification off, including a standard's; wins over `--verify` |
| `--trim` | bool | off | Issue `BLKDISCARD` over the device afterwards |
| `--batch-mode`, `--yes` | bool | off | Do not ask for confirmation |

`--passes` and `--standard` are checked first, with or without `--full`. The
whole `--passes` value must be a number from 1 to 100, or the command fails
with `usage: wipe: --passes wants 1-100, not "<value>"`. An unknown standard
fails with `usage: wipe: unknown --standard "<name>" (want nist, dod3 or
dod7)`. Both exit 1.

The command prints what it will destroy and asks
`Type 'YES' to confirm wipe: `. Any other answer, end of input or a read
error prints `Wipe canceled: <cause>` to standard error and exits 1.
`--batch-mode` (or `--yes`) skips the question. On success it prints
`Volume wiped successfully.`

The device is opened with `O_EXCL`, so a device that is mounted, open as a
mapping, or otherwise held is refused (exit 5, see
[volumes/cli.md](../volumes/cli.md#exit-status)). Close the volume first
([volumes/cli.md](../volumes/cli.md#close)). The exclusive open reopens the
locked device itself, never the path again, so a symlink re-pointed after the
lock cannot redirect the wipe.

## Header-only (default)

```bash
sudo luks2 wipe /dev/sdXN
```

Zeroes both header copies and the whole keyslots area, plus every keyslot area
the header lists, using the geometry of a header copy whose checksum is valid.
Any other header copy found at a legal offset is zeroed too: its binary header
and its JSON. Nothing at or past the start of the data segment is touched.

This is a crypto-erase: the data segment is left in place, and nothing on
the device can derive its key afterwards. A header backup that holds the
keyslots area (`cryptsetup luksHeaderBackup`, or a copy of the first
megabytes) still holds that key material, and restored onto the device it
opens the data again; where such a backup may exist, use `--full`. If no
header copy has a valid checksum, the keyslots area cannot be located: the
first 32 KiB and every recognizable copy are zeroed, the wipe still reports
success, and you should use `--full`.

`--passes`, `--random`, `--standard`, `--verify`, `--no-verify` and `--trim`
shape the full overwrite, so without `--full` they fail with
`usage: wipe: --<option> only applies with --full` (exit 1) rather than being
silently ignored.

## Full device (`--full`)

Overwrites the whole device once per pass, syncing after each pass. The
options are in the table above.

| Standard | Passes |
|---|---|
| `nist` | random |
| `dod3` | zeros, ones, random |
| `dod7` | zeros, ones, random, random, zeros, ones, random |

`dod3` and `dod7` turn verification on. Verification reads the device back with
`O_DIRECT`, past the page cache (for a loop device, its backing file too), and
compares every byte with the final pass. A random pass is AES-256-CTR under a
fresh key, so it is checked like any other. If the device cannot be read past
the page cache, verification fails instead of reading the cache. A file on tmpfs or ramfs has no
other storage, so it is read normally. A read-back that differs fails with the offset of the first differing byte (exit 1).

A `--trim` that the device refuses, or a regular file, is ignored silently.

```bash
sudo luks2 wipe --full /dev/sdXN                  # one pass of zeros
sudo luks2 wipe --full --verify /dev/sdXN         # zeros, read back
sudo luks2 wipe --full --random --passes 3 /dev/sdXN
sudo luks2 wipe --full --standard nist --trim /dev/sdXN
sudo luks2 wipe --full --standard dod3 --no-verify --batch-mode /dev/sdXN
```

There is no recovery from a full wipe.
