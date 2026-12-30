# Volumes — user guide

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

## Prerequisites

- Linux, with device-mapper and the kernel keyring available. Root is needed
  to create a mapping, a loop device or a mount; reading a header or managing
  keyslots on a file you own is not.
- Inside a container, the keyring syscalls (`add_key`, `keyctl`,
  `request_key`) must be allowed by seccomp; Docker's default profile denies
  them.
- The `luks2` binary in a directory `sudo` searches: see
  [Install](../../README.md#install), or build `build/luks2` from a checkout
  with `make build` and copy it to `/usr/local/bin`.
- Kernel support for dm-crypt, for loop devices (file volumes) and for
  dm-integrity (`--integrity` volumes). `luks2` loads no kernel module itself.
- `RLIMIT_MEMLOCK` for each concurrent operation: about 1 MiB, whoever wrote
  the header. A volume this library created without `--integrity` needs about
  512 KiB; keyslots with a volume key over 128 bytes are refused before
  anything is derived.
- No configuration file and no environment variable of its own: the CLI is
  configured by its arguments and flags only. The `cli.md` pages list the
  flags and their defaults; start with [this one](cli.md). The Go runtime's
  `GODEBUG=fips140=on` or `only` selects [FIPS mode](../fips/user.md). `create` has no data-cipher,
  key-size or sector-size option; the library's `FormatParams` sets the data
  cipher, key size and sector size.

## First run: encrypt a file as a volume

```bash
sudo luks2 create /srv/secret.luks 1G
# prompts for a passphrase (twice) and an optional label, formats,
# attaches a loop device,
# opens it as luks-auto, and runs mkfs.ext4
sudo luks2 mount luks-auto /mnt/secret
```

Write to `/mnt/secret`, then tear down in reverse order:

```bash
sudo luks2 unmount /mnt/secret
sudo luks2 close luks-auto
sudo losetup -d "$(sudo losetup -n -O NAME -j /srv/secret.luks)"   # the loop device create attached
```

## Common tasks

### Reopen an existing volume

```bash
dev=$(sudo losetup -f --show /srv/secret.luks)   # the device attach chose
sudo luks2 open "$dev" secret
sudo luks2 mount secret /mnt/secret
```

### Format a block device directly, without a loop device

```bash
sudo luks2 create /dev/sdb1
sudo luks2 open /dev/sdb1 backup
sudo mkfs.ext4 /dev/mapper/backup
sudo luks2 mount backup /mnt/backup
```

### Run unattended, from a script or systemd unit

Use `--key-file` instead of a terminal prompt:

```bash
#!/bin/sh
set -eu
KEY=/etc/luks/backup.key   # mode 0400, root-owned

luks2 open --key-file "$KEY" /dev/sdb1 backup
trap 'luks2 unmount /mnt/backup || :; luks2 close backup' EXIT
luks2 mount backup /mnt/backup
rsync -a --delete /srv/ /mnt/backup/srv/
```

There is no `--passphrase` option: command-line arguments and the environment
are readable by other processes. See [cli.md](cli.md#key-input) for every
other way to supply a passphrase without a terminal.

### Check whether a passphrase still works, without unlocking

```bash
sudo luks2 testkey --key-file /etc/luks/backup.key /dev/sdb1
```

Detail: [keyslots/cli.md](../keyslots/cli.md#testkey).

### Run the CLI image

`make docker-run ARGS="version"` builds the image `go-luks2-cli` from
`build/docker/cli` and runs it with the seccomp profile and device rules the
integration suite uses.
[The integration container](engineering.md#the-integration-container) lists
each privilege and why it is needed. The host must have device-mapper loaded.

That command gives the container none of your files or disks. To pass some in,
run the launcher from the checkout, with Docker's own options before `--`:

```bash
make docker-build-cli docker-run-bin
IMAGE=go-luks2-cli build/docker-run --rm -v /srv:/srv:ro -- header show /srv/data.luks
```

Root in the container cannot override file permissions, so the file must be
one that root owns or that others can read. The image build installs
`cryptsetup-bin`, `util-linux` and `kmod`, and no `mkfs` package: `create` on a
file, which makes a filesystem, belongs on a host that has `mkfs.<type>`.

### Clean up after a crash

If `luks2` was killed, a mapping, a loop device or a keyring entry may remain:

- Mapping: `sudo luks2 close <name>`.
- Loop device: `sudo losetup -j <file>` names it; `sudo losetup -d <device>`
  detaches it.
- Keyring entry: when `luks2` reports that a key may still be present, run the
  `keyctl unlink` command the error prints.
- Damaged primary header: [restore it from the secondary](../header/user.md#recover-from-a-damaged-primary-header).
- Interrupted key rotation: [finish it](#finish-an-interrupted-key-rotation).

### Finish an interrupted key rotation

A volume whose key rotation was interrupted does not open until the rotation is
finished. The CLI has no reencrypt command, so use cryptsetup:

```bash
sudo cryptsetup reencrypt --resume-only <device>
```

If it exits with `Device requires reencryption recovery. Run repair first.`,
the run stopped while it was rewriting a part of the data. Recover that part,
then resume:

```bash
sudo cryptsetup repair <device>
sudo cryptsetup reencrypt --resume-only <device>
```

Run `repair` only when cryptsetup asks for it: a run that stopped between two
parts resumes without it.

From Go, `(*luks2.Volume).ResumeReencrypt` recovers the part itself and needs no
`repair`. It refuses with `ErrUnsupported` a run with checksum resilience,
started by another tool, that stopped with a part half rewritten; finish that
one with the cryptsetup commands above.

### Upgrade

Releases are prereleases (`-alpha` or `-rc.N`), and any of them may change the
API or the CLI. Read the entries
marked BREAKING in [CHANGELOG.md](../../CHANGELOG.md) and the
[versioning policy](../README.md#versioning-policy). The changes in an alpha
published since the last CHANGELOG section are in
[changelog.d](../../changelog.d/) at its tag. Then
[back the header up](../header/user.md#back-up-and-restore-the-whole-header),
install the new binary and run `sudo luks2 testkey <device>` on each volume.
Open volumes can stay open: the mapping is in the kernel, and no `luks2`
process stays running.

## Troubleshooting

| Symptom | Likely cause | Next step |
|---|---|---|
| `open` fails with `master key verification failed` | Wrong passphrase, or damaged key material (the two look the same) | Try the passphrase again; if certain it is right, check with another keyslot or a recovery key ([recovery-keys](../recovery-keys/user.md)) |
| `open` fails with `session keyring` | Keyring syscalls blocked or unsupported, or the kernel key quota is full | Follow the remedy that ends the message; inside a container, allow `add_key`/`keyctl`/`request_key` in seccomp |
| `close` fails with `volume is still mounted` | A filesystem on the mapping is mounted | `luks2 unmount <mountpoint>`; if that reports it busy, `fuser -mv <mountpoint>` lists the processes using it |
| `close` fails with `device-mapper target is held open` | Something `close` cannot see as a mount still has the mapping open (a ZFS pool, a mount in another mount namespace) | Find the holder with the commands the message prints |
| `mount` refuses with "may be empty or may carry more than one signature" or "carries more than one filesystem signature" | `blkid` could not pick one filesystem type. A `blkid` that exits 2 for several signatures, as util-linux 2.41.5 does, gives the first message for them too | Run `sudo wipefs -n /dev/mapper/<name>` before anything else. If it lists a filesystem, pass its type with `-t <type>`; make a filesystem only if it lists nothing, because `mkfs` destroys what is there |
| A key file "does not work" though the text looks right | The trailing newline from `echo` is part of the passphrase | Use `printf %s` instead of `echo` when writing the key file, or know that `create` wrote the passphrase with the newline it was given — see [cli.md](cli.md#the-trailing-newline) |
| `create` on a block device refuses, naming a filesystem or LUKS signature | The device already holds data | Confirm it is the right device, then `--force` |
| `open` refuses, naming the mandatory requirement `online-reencrypt…` | A key rotation was interrupted | [Finish the rotation](#finish-an-interrupted-key-rotation) with cryptsetup, or with `(*luks2.Volume).ResumeReencrypt` from Go; the CLI has no reencrypt command |

For a failure not in this table, [cli.md](cli.md#failures) under `open` lists
more `luks2 open` messages and what they mean.
