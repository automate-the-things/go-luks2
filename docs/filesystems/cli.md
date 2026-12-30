# Filesystems — CLI

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

The `luks2` CLI reaches `pkg/filesystem` from four verbs. The verbs are
defined in [volumes/cli.md](../volumes/cli.md); this page states what each does
with the filesystem package. Code: `internal/cli/create.go`,
`internal/cli/mount.go`, `internal/cli/volume.go`.

| Verb | Calls | Detail |
|---|---|---|
| `luks2 create <path> <size> [ext4\|xfs\|vfat]` (file volume) | `Make` | Unlocks the new file as the mapping `luks-auto` and runs `mkfs.ext4`, `mkfs.xfs` or `mkfs.fat` on it. The filesystem defaults to `ext4`; any other name, `zfs` included, is refused with exit 1. Only `Label` is set: the label is asked for when the passphrase came from a terminal, and is empty with `--key-file` or no terminal. Every other `MakeParams` field takes its default. |
| `luks2 mount [--type\|-t <fstype>] [--allow-suid] [--allow-dev] <name> <mountpoint>` | `IsMounted`, `Detect`, `Mount` | See the flags below. A mountpoint that is already a mount point is refused with exit 1. A mountpoint that does not exist is created (mode 0750). |
| `luks2 unmount <mountpoint>` | `IsMounted`, `Unmount` | No flags, so no `Force`, `Detach` or `Expire`. A path `/proc/mounts` does not list as a mount point is refused with exit 1 and `Not mounted: <path>` on stderr. |
| `luks2 close <name>` | `DeviceMounted` | Refuses with exit 1 while a filesystem on the mapping is mounted, by device number. |

`mount` flags:

| Flag | Type | Default | Effect |
|---|---|---|---|
| `--type`, `-t` | string | detected | Filesystem type passed to `mount(2)`. Without it, the type is what `blkid -p` finds on `/dev/mapper/<name>`; nothing found, more than one signature or a non-filesystem is refused with exit 1. An empty value, or both spellings naming different types, is a usage error (exit 1). |
| `--allow-suid` | bool | off | Drop `nosuid`: honor setuid and setgid bits. |
| `--allow-dev` | bool | off | Drop `nodev`: interpret device nodes. |

When `mount` reports that the device may be empty or may carry more than one
signature, `blkid` could not tell which. The volume may hold data: run
`wipefs --no-act /dev/mapper/<name>`, which lists the signatures and changes
nothing, or name the type with `-t`.

`mount` and `unmount` resolve a relative mountpoint against the working
directory and follow its symlinks, because `/proc/mounts` lists the real path. A
path that cannot be resolved, such as a mountpoint that does not exist yet, is
only made absolute.

```bash
sudo luks2 create /srv/data.luks 1G xfs
sudo luks2 mount luks-auto /mnt/data
sudo luks2 mount -t ext4 --allow-dev myvolume /mnt/other
sudo luks2 unmount /mnt/data
sudo luks2 close luks-auto
```

A block-device `create` formats LUKS2 only and makes no filesystem; run
`mkfs.<type>` on `/dev/mapper/<name>` yourself after `open`.

## No CLI

These operations have no verb. Reach them from the Go API, or run the
underlying tool yourself:

| Operation | Library call | By hand |
|---|---|---|
| Check | `filesystem.Check` | `e2fsck -n`, `xfs_repair -n`, `fsck.fat -n`, `zpool scrub` |
| Repair | `filesystem.Repair` | `e2fsck -p`, `xfs_repair`, `fsck.fat -a`, `zpool scrub` |
| Inspect | `filesystem.Inspect` | `blkid -o export <device>` |
| Make with options (journal size, ZFS pool, ...) | `filesystem.Make` with `MakeParams` | `mkfs.*`, `zpool create` |
| Detect on its own | `filesystem.Detect` | `blkid -p -o export <device>` |

Every verb above needs root, and needs the tools it runs to be installed: see
[user.md](user.md#requirements). The CLI is embedded only; there is no server
and no transport selection.
