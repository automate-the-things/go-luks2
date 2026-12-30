# Filesystems — engineering

> **Status: NORMATIVE** · Last verified: 2026-12-27 against da60691e
> Conflicts with this document are defects. Fix them here first.

Package `github.com/jeremyhahn/go-luks2/pkg/filesystem`. Linux only. Every name
below is checked against `go doc -all ./pkg/filesystem`.

## Exported surface

### Functions

| Function | Behavior |
|---|---|
| `Supported() []Type` | The types `Make` and `Check` accept. Returns a copy. |
| `Make(ctx, device string, t Type, p MakeParams) error` | Creates a filesystem of type `t` on a device path. |
| `Check(ctx, device string, t Type) (CheckResult, error)` | Checks without writing (ZFS: starts a scrub). |
| `Repair(ctx, device string, t Type) (CheckResult, error)` | `Check` with repair enabled for ext4, xfs and vfat. |
| `Detect(ctx, device string) (Type, error)` | The filesystem `blkid -p` identifies on the device. |
| `Inspect(ctx, device string) (*Info, error)` | Label, UUID, type and block size from `blkid`'s cache. |
| `Mount(ctx, p MountParams) error` | `mount(2)`. |
| `Unmount(ctx, target string, flags UnmountFlags) error` | `umount2(2)`. |
| `IsMounted(ctx, target string) (bool, error)` | Whether `target` is a mount point, from `/proc/mounts`. |
| `DeviceMounted(ctx, major, minor uint32) (bool, error)` | Whether a filesystem on that device number is mounted, from `/proc/self/mountinfo`, in this process's mount namespace. |

### Types and constants

| Name | Definition |
|---|---|
| `Type` | `string`, spelled as `blkid` and the tools spell it (`vfat`, not `fat32`) |
| `Ext4`, `XFS`, `ZFS`, `FAT32` | `"ext4"`, `"xfs"`, `"zfs"`, `"vfat"`. `Supported()` returns these four. |
| `MakeParams` | `Label string`, `BlockSize int` (ext4 only, 0 = default; xfs takes `XFSParams.BlockSize`), `Force bool`, `Ext4 *Ext4Params`, `XFS *XFSParams`, `ZFS *ZFSParams`. A field left at zero leaves that choice to the tool. |
| `Ext4Params` | `JournalSize`, `InodeSize`, `InodesPerGroup int`; `ReservedBlocksPercent float64`; `StrideSize`, `StripeWidth int`; `DisableMetadataChecksums`, `EnableLargeDir`, `Enable64bit bool` |
| `XFSParams` | `AgCount`, `BlockSize`, `InodeSize`, `SectorSize`, `LogSize int`; `RealTime`, `RefLink`, `BigTime`, `NoAlign bool` |
| `ZFSParams` | `PoolName`, `DatasetName`, `Compression`, `RecordSize`, `MountPoint string`; `Ashift int`; `EnableDedup bool`; `Features []string`; `Properties map[string]string` |
| `CheckResult` | `Repaired bool`, `RebootRequired bool` |
| `Info` | `Type Type`, `Label`, `UUID string`, `BlockSize int`, `TotalSize`, `UsedSize`, `FreeSize uint64`, `MountPoint string` |
| `MountParams` | `Source`, `Target string`, `Type Type` (empty = detect), `Flags uintptr` (`mount(2)` flags), `Data string` |
| `UnmountFlags` | `int`. `Force`, `Detach`, `Expire`; zero is an ordinary unmount. |
| `Error` | Alias of the internal error shape: `Op` and `Path` (the call and its device or target), a classifying `Kind`, a `Detail` string and a wrapped `Err`. |
| `CommandError` | `Command string`, `ExitCode int`, `Output string`, `Err error`; has `Error()` and `Unwrap()`. |

`Info.TotalSize`, `UsedSize`, `FreeSize` and `MountPoint` are reserved: `Inspect`
does not fill them.

### Tools

| Operation | Program | Arguments |
|---|---|---|
| `Make` ext4 | `mkfs.ext4` | `-L`, `-b`, `-F`, `-J size=`, `-I`, `-m`, `-E stride=,stripe_width=`, `-O 64bit,dir_index,large_dir,^metadata_csum`, then `-- device` |
| `Make` xfs | `mkfs.xfs` | `-L`, `-f`, `-b size=`, `-s size=`, `-i size=`, `-d agcount=`, `-l size=…m`, `-m reflink=,bigtime=`, `-d noalign`, then `-- device` |
| `Make` vfat | `mkfs.fat` | `-F 32`, `-n label`, then `-- device` |
| `Make` zfs | `zpool create`, then `zfs create` for a named non-`root` dataset | `-f`, `-m`, `-o ashift=`, pool properties, `-O` dataset properties, `-o feature@<name>=enabled`, then `-- pool device`; `zfs create` gets the same dataset properties as `-o`, then `-- pool/dataset` |
| `Check` / `Repair` ext4 | `e2fsck` | `-n` / `-p`, then `-- device` |
| `Check` / `Repair` xfs | `xfs_repair` | `-n` / none, then `-- device` |
| `Check` / `Repair` vfat | `fsck.fat` | `-n` / `-a`, then `-- device`; a repair that exits 1 is rechecked with `-n` |
| `Check` / `Repair` zfs | `zpool scrub` | `-- pool` |
| `Detect` | `blkid` | `-p -o export -- device` |
| `Inspect` | `blkid` | `-o export -- device` |

Each `Make` option appears only when its `MakeParams` field is set; with no
options the command is the program and `-- device` (vfat keeps `-F 32`).
`Ext4Params.InodesPerGroup` and `XFSParams.RealTime` are accepted and ignored.
`Make` for ZFS requires `MakeParams.ZFS` with a `PoolName`. `DatasetName` empty or
`root` creates the pool only. When `zfs create` fails, the pool `zpool create`
made stays on the device: the error says so and still matches `*CommandError`.
Create the dataset by hand, or destroy the pool. `Force` reaches `mkfs.ext4`, `mkfs.xfs` and
`zpool create`; `mkfs.fat` gets no force flag. vfat uses only `Label`.

`Make` itself does not look for existing data; `Force` only tells the tool to
skip its own refusal. Without it `mkfs.xfs` and `zpool create` refuse a device
that already holds a filesystem they recognize. `mkfs.ext4` asks about one only
on a terminal, which `Make` does not give it, and `mkfs.fat` never asks, so both
overwrite it. Call `Detect` first when the device may hold data. `Force` does
not make `mkfs.ext4` or `mkfs.xfs` accept a mounted device.

## Invariants

- Every function that takes a `ctx` returns `ctx.Err()` as its error kind,
  without running anything, when `ctx` is already done.
- When `ctx` ends while a tool runs, the tool's process group gets `SIGTERM`,
  then `SIGKILL` if it is still there 5 seconds later. A run that fails
  because of it matches the context error. A canceled `Make` or `Repair` can leave the device part-written.
- A device is named by path, or by number in `DeviceMounted`. A device-mapper
  mapping name is the caller's to resolve and verify first. ZFS
  `Check`/`Repair` take a pool name.
- `Make`, `Check` and `Repair` refuse an unsupported type, the empty type
  included, with `ErrUnsupported` before a device is touched. `Mount` passes a
  named type to the kernel unchecked.
- Tools are resolved from a fixed set of system directories, never `PATH`, and
  run with `PATH` limited to those directories and `LC_ALL=C`; operands follow
  `--` ([architecture.md](architecture.md#trust-boundary-external-programs)).
- `Detect` never uses `blkid`'s cache; `Inspect` does, and can be stale after
  a `Make`.
- `Detect` returns the type `blkid` names, which need not be in `Supported()`.
  A member of a ZFS pool is `zfs_member`, not `ZFS`: `blkid` gives it the usage
  `filesystem`, so it is not `ErrNotDetected`. `Mount` with no type passes
  that name to the kernel, which refuses it as an unknown filesystem type.
- `Mount` refuses a target that does not exist (`ErrInvalidArgument`). It has no
  already-mounted refusal: stacking is legal, and `IsMounted` answers the
  question.
- `Unmount` validates flags before the syscall: a value outside `Force`,
  `Detach`, `Expire`, or `Expire` combined with `Force` or `Detach`, is
  `ErrInvalidArgument`. The kernel decides whether the path is a mount point;
  an `EINVAL` is reported as `ErrNotMounted`. The kernel also answers `EINVAL`
  for a mount that is locked because it came from a more privileged mount
  namespace, and for `Expire` on the caller's root mount, so those two are
  `ErrNotMounted` although the path is a mount point.
- `Force` in `Unmount` is `MNT_FORCE`: it asks the filesystem to abort pending
  requests, which network filesystems and FUSE implement and ext4, xfs and vfat
  do not. A mount still in use fails with `EBUSY` either way; `Detach` is the
  flag that takes it out of the tree at once.
- `Expire` takes two calls. The first marks a mount that is not in use and
  returns an error that matches `unix.EAGAIN`, with the mount still in place; a
  second call unmounts it if nothing has used it since. A mount in use fails
  with `EBUSY`.
- `Check` never writes for ext4, xfs and vfat. A ZFS `Check` starts a scrub,
  which repairs damaged data on a redundant pool, and returns once it has
  started.
- `Repair` for ext4 treats `e2fsck` exits 1 to 3 (bit 1 corrected, bit 2
  corrected and reboot requested) as success; a status with an uncorrected or failure bit is an
  error. A vfat repair that `fsck.fat` reports by exiting 1 is confirmed with a
  read-only recheck. `xfs_repair` and `zpool scrub` report neither, so their
  `CheckResult` is always zero. ZFS ignores repair.
- `IsMounted` compares `target`, as text, with the mount points in
  `/proc/mounts` after decoding their octal escapes. A relative path or a path
  through a symlink does not match; pass the absolute real path.
- `DeviceMounted` matches the device number, so a filesystem mounted through
  an alias path is still seen.
- Nothing here holds state across calls.

## Error semantics

| Error | Returned when |
|---|---|
| `ErrInvalidArgument` | A ZFS pool, dataset, feature or property name could be read as an option or breaks the tool's naming rules (also the pool name of a ZFS `Check` or `Repair`); a ZFS `Compression` or `RecordSize` that is not such a token; `Ashift` other than 0 or 9 to 16; a `MountPoint` that is not an absolute path, `none` or `legacy`, or that holds a NUL or newline; a property value with a NUL or newline; `ZFSParams` missing or `PoolName` empty on a ZFS `Make`; a bad `UnmountFlags`; a `Mount` target that does not exist. |
| `ErrUnsupported` | `Make`, `Check` or `Repair` is given a type outside `Supported()`, including `ext2`, `ext3` and the empty string. |
| `ErrNotDetected` | `Detect`, or `Mount` with no type, found no signature, more than one, or one that is not a filesystem. The message names what was found when `blkid` reports it; when `blkid` exits 2 it says that the device may be empty or may carry more than one signature. |
| `ErrTool` | A program is not in the fixed directories or is not an executable regular file, or it or a directory above it is owned by another user or writable by group or others (a sticky directory may be). A symlink on the way must be owned by root or the calling user. |
| `ErrNotMounted` | `umount2(2)` answered `EINVAL`: `Unmount`'s target is not a mount point, or is one of the two mounts named under [Invariants](#invariants). |
| `*CommandError` | A creator, checker or `blkid` ran and exited unsuccessfully, or could not be started. `ExitCode` is -1 when it did not start or did not exit normally. `Output` is its combined stdout and stderr, except for `blkid` in `Detect` and type-detecting `Mount`, where it is stdout only. `Command` is the program, or `zpool create` / `zfs create` for ZFS `Make`; a `zfs create` failure arrives inside an `Error` that says the pool was created. `Unwrap` reaches the run error, so a program that was not found also matches `ErrTool`. |
| `Error` with an I/O kind | Any failed `mount(2)`, a failed `umount2(2)` other than `EINVAL` (the `EAGAIN` of a first `Expire` included), or an unreadable mount table. |

`Inspect` reports a `blkid` failure as an `Error` whose detail is `blkid failed`;
its kind is the context error when `ctx` ended, and `ErrTool` otherwise, whether
the program was unavailable or exited nonzero. Match with
`errors.Is` for the sentinels and `errors.As` for `*CommandError`.

When a tool is absent: `Make`, `Check`, `Repair` and `Detect` return a
`*CommandError` (`ExitCode` -1) that matches `ErrTool`; `Inspect` returns an
`Error` that matches `ErrTool`; `Mount` with an explicit type needs no tool and
still works; `Mount` with no type needs `blkid`. Nothing falls back to another
location or another tool.

## Configuration

None. No environment variables, files or options; behavior is set by the
arguments. The tool directory list and the tool environment are fixed in the
package.

## Persistence

The package keeps no state of its own. The tools and the kernel write to the
device and the mount table; `blkid` can also update its cache file during
`Inspect`, and `zpool create` and `zfs create` mount what they create and record
the pool in ZFS's own cache file, unless its properties say otherwise.

## Test strategy

- Unit tests substitute the tool runner and the syscalls behind unexported
  seams, and use fake programs on a controlled directory, so they need neither
  root nor a real device. The mount-table parsers are driven from tables the
  test writes, including escaped paths.
- Integration tests under `test/integration/filesystem/` run the package against
  real devices and the real tools, as root. They cover ext4 and xfs. vfat and
  ZFS are covered by the unit tests only.
- The per-package coverage floor is in `coverage-floors.txt`.

## Observability

None. The package does not log; a `*CommandError` carries the tool's output for
the caller to log.
