# Loop devices — CLI

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

No verb of its own: there is no `luks2 loop` command group, and no flag
selects or configures a loop device. One verb reaches this feature, and two
more are documented here for how they treat a loop device.

| Verb | Uses a loop device | Documented in |
|---|---|---|
| `create <path> <size> [filesystem]` (file volume) | Attaches one, and detaches it again on a failure | [volumes/cli.md](../volumes/cli.md#file-volume) |
| `open <device> <name>` | Takes one, never attaches it; an image file is refused | [volumes/cli.md](../volumes/cli.md#open) |
| `close <name>` | Never detaches one | [volumes/cli.md](../volumes/cli.md#close) |

Exit statuses follow [volumes/cli.md](../volumes/cli.md#exit-status)
(`exitTable` in `internal/cli/exit.go`). No loop-device error has a row of
its own: a refused open comes back as an I/O error, not
`loop.ErrPermissionDenied`, so each exits 1. Root is required.

## create (file volume)

```
luks2 create [options] <path> <size> [filesystem]
```

The options are in [volumes/cli.md](../volumes/cli.md#create). After
formatting `<path>`, `create` attaches it to a free loop device, opens the
device as `/dev/mapper/luks-auto` and makes the filesystem on the mapping.
On success the loop device stays attached, holding the open volume.

```bash
sudo luks2 create /srv/data.luks 1G
sudo luks2 mount luks-auto /mnt/encrypted
# later
sudo luks2 unmount /mnt/encrypted
sudo luks2 close luks-auto
sudo losetup -j /srv/data.luks          # shows the device
sudo losetup -d "$(sudo losetup -n -O NAME -j /srv/data.luks)"
```

| Failure | What is printed | Status |
|---|---|---|
| `--integrity` with the path of a new file | `--integrity needs a block device; attach the file to a loop device first`. No file is created. | 1 |
| The attach fails | `Failed to set up a loop device for <path>: …`, `The container was formatted but is not open. Attach a loop device by hand:` and `losetup -f --show <path>`. The formatted file is kept. | 1 |
| Opening, unlocking or activating on the loop device fails | `Failed to open /dev/loopN: …`, then `Detached loop device /dev/loopN.` or, if that detach failed, `Failed to detach loop device /dev/loopN: …` and `Detach it with: losetup -d /dev/loopN`; last, `The container at <path> was formatted but is not open.` | The open failure's own status |
| `mkfs` fails | `Failed to create the <filesystem> filesystem: …`. `luks-auto` is closed and then the loop device detached (not attempted if the close failed); a failed step prints `Failed to close luks-auto: …; run: luks2 close luks-auto` or `Failed to detach /dev/loopN: …; run: losetup -d /dev/loopN` | The mkfs failure's status |

A detach the kernel deferred because something still holds the device counts
as detached: the kernel releases it when the last user goes away.

## open

```
luks2 open [--key-file <path>] <device> <name>
```

`<device>` may be a loop device. An image file is refused with `identify
the device to map <path>` (status 1); attach it first:

```bash
dev=$(sudo losetup -f --show /srv/data.luks)   # the device attach chose
sudo luks2 open "$dev" data
```

## close

`luks2 close <name>` removes the mapping only. A loop device under it, whether
`create` attached it or you did, stays attached until `losetup -d`.
