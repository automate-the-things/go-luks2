// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package dmcrypt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/anatol/devmapper.go"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/internal/clock"
	dmpkg "github.com/jeremyhahn/go-luks2/internal/dm"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	keyringpkg "github.com/jeremyhahn/go-luks2/internal/keyring"
	"github.com/jeremyhahn/go-luks2/internal/reencryptlive"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// seams is this package's substitutable state: dm and keyring mechanism, device directory, node stat and clock.
type seams struct {
	create     func(ctx context.Context, name, uuid string) (uint64, error)
	load       func(name string, tables ...devmapper.Table) error
	suspend    func(name string) error
	resume     func(name string) error
	infoByName func(name string) (*devmapper.DeviceInfo, error)
	remove     func(name string) error

	// liveTable returns the backing device ("major:minor") of each target in
	// the live table of a mapping and the table's length in sectors, and
	// nothing else of the table; holders lists the devices stacked on a
	// block device (sysfs holders, "dm-<minor>" for a mapping).
	liveTable func(name string) (dmpkg.LiveTable, error)
	// inactiveTable reads the table pending in a mapping's inactive slot
	// as liveTable reads the live one; clearDev discards that pending
	// table (DM_TABLE_CLEAR) by device number.
	inactiveTable func(name string) (dmpkg.LiveTable, error)
	clearDev      func(devNo uint64) error
	// suspendDev, resumeDev and loadDev drive an online rotation's mapping
	// by its device number alone (no name or UUID in the request), so a
	// rename or a new mapping under the old name cannot redirect them;
	// pinDevice opens the mapping's block node read-only and checks it is
	// devNo, so the device cannot be removed and its number reused while
	// the returned file is open.
	suspendDev func(devNo uint64) error
	resumeDev  func(devNo uint64) error
	loadDev    func(devNo uint64, targets ...dmpkg.CryptTarget) error
	pinDevice  func(ctx context.Context, name string, info *devmapper.DeviceInfo) (io.Closer, error)
	holders    func(major, minor uint32) ([]string, error)
	ensureNode func(ctx context.Context, name string, info *devmapper.DeviceInfo) error
	waitReady  func(ctx context.Context, name string, info *devmapper.DeviceInfo) error

	// loadIntegrity loads a dm-integrity table (the devmapper package has
	// none); readIntegritySuperblock reads the dm-integrity superblock
	// sector at offset of the block device at path, which must be devNo.
	loadIntegrity           func(name string, table dmpkg.IntegrityTable) error
	readIntegritySuperblock func(path string, devNo, offset uint64) ([]byte, error)

	// dropCachedSuperblock evicts the host page cache over the superblock
	// sectors at offset of the block device at path (devNo). The kernel
	// writes the superblock through dm-integrity, under the device's page
	// cache; a page cached before (the zeros Format wrote, or a readahead)
	// would otherwise be what readIntegritySuperblock returns.
	dropCachedSuperblock func(path string, devNo, offset uint64) error

	// zeroIntegritySuperblock zeroes the superblock sectors at offset of the
	// block device at path (devNo), so a dm-integrity table loaded next
	// formats a fresh superblock; wipeDevice writes zeros over the whole
	// device at path, honoring ctx between chunks, and syncs it.
	zeroIntegritySuperblock func(path string, devNo, offset uint64) error
	wipeDevice              func(ctx context.Context, path string) error

	keyring keyringpkg.Syscalls
	// joinSessionRing gives the calling (discarded) thread a private
	// session keyring before an online rotation's table load.
	joinSessionRing func() error
	// withTarget is pkg/luks2's target hold: Activate reads its target and
	// installs its table inside it, under the volume's shared lock.
	withTarget    targetHold
	devDir        string
	blockNodeRdev func(path string) (uint64, error)
	makeBlockNode func(path string, devNo uint64) error
	clock         clock.Clock
}

// sys is the live seam, set in init to avoid an initialization cycle; tests substitute it and restore it with t.Cleanup.
var sys seams

func init() {
	sys = liveSeams()
}

func liveSeams() seams {
	return seams{
		create:     createTarget,
		load:       func(name string, tables ...devmapper.Table) error { return devmapper.Load(name, 0, tables...) },
		suspend:    devmapper.Suspend,
		resume:     devmapper.Resume,
		infoByName: devmapper.InfoByName,
		remove:     devmapper.Remove,
		ensureNode: ensureDeviceNode,
		waitReady:  waitForDeviceReady,

		loadIntegrity:           dmpkg.LoadIntegrityTable,
		liveTable:               dmpkg.ReadLiveTable,
		inactiveTable:           dmpkg.ReadInactiveTable,
		clearDev:                dmpkg.ClearTableDevice,
		suspendDev:              dmpkg.SuspendDevice,
		resumeDev:               dmpkg.ResumeDevice,
		loadDev:                 dmpkg.LoadCryptTable,
		pinDevice:               pinDevice,
		holders:                 dmpkg.Holders,
		readIntegritySuperblock: readIntegritySuperblock,
		dropCachedSuperblock:    dropCachedSuperblock,
		zeroIntegritySuperblock: zeroIntegritySuperblock,
		wipeDevice:              wipeDevice,

		keyring:         keyringpkg.Live(),
		joinSessionRing: joinAnonymousSessionRing,
		withTarget:      liveTargetHold,
		devDir:          "/dev",
		blockNodeRdev:   statBlockRdev,
		makeBlockNode:   makeBlockNodeDefault,
		clock:           clock.System{},
	}
}

// targetHold runs install with v's target and header UUID while v's shared
// lock is held.
type targetHold = func(ctx context.Context, v *luks2.Volume, key *luks2.Key, install func(headerUUID string, t *luks2.Target) error) error

// liveTargetHold runs the hold pkg/luks2 registered in its init, which runs
// before this package's.
func liveTargetHold(ctx context.Context, v *luks2.Volume, key *luks2.Key, install func(string, *luks2.Target) error) error {
	hold, ok := reencryptlive.TargetHold().(targetHold)
	if !ok {
		return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "pkg/luks2 registered no target hold"}
	}
	return hold(ctx, v, key, install)
}

// createTarget issues DM_DEV_CREATE via internal/dm, mapping an oversized name or UUID to ErrInvalidName.
func createTarget(ctx context.Context, name, uuid string) (uint64, error) {
	devNo, err := dmpkg.CreateTarget(ctx, name, uuid)
	if errors.Is(err, dmpkg.ErrNameTooLong) {
		return 0, &errs.Error{Kind: ErrInvalidName,
			Detail: "the device-mapper name or UUID does not fit the create ioctl without being cut"}
	}
	return devNo, err
}

// statBlockRdev stats path and returns its raw device number, refusing
// anything that is not a block device. isOurNode uses it to identify
// device-mapper nodes.
func statBlockRdev(path string) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return 0, err
	}
	return blockRdev(path, &st)
}

// blockRdev returns the device number a block device's stat names, and
// refuses any other file type.
func blockRdev(path string, st *unix.Stat_t) (uint64, error) {
	if st.Mode&unix.S_IFMT != unix.S_IFBLK {
		return 0, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "not a block device: " + path}
	}
	return uint64(st.Rdev), nil //nolint:unconvert // Rdev is not uint64 on every GOARCH
}

// readIntegritySuperblock reads the dm-integrity superblock sector at
// offset of the block device at path, after confirming through the open
// descriptor that it is the device devNo the verified Target names.
func readIntegritySuperblock(path string, devNo, offset uint64) ([]byte, error) {
	f, err := openVerifiedBlock(path, os.O_RDONLY, devNo)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if offset > math.MaxInt64 {
		return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "segment offset past the largest file offset"}
	}
	b := make([]byte, dmpkg.IntegritySuperblockSize)
	if _, err := f.ReadAt(b, int64(offset)); err != nil {
		return nil, err
	}
	return b, nil
}

// dropCachedSuperblock evicts the page cache of the dm-integrity superblock
// sectors at offset of the block device at path, which must be devNo. The
// pages are clean (zeroIntegritySuperblock synced them), so eviction loses
// nothing; the next read goes to the device and sees what the kernel wrote.
func dropCachedSuperblock(path string, devNo, offset uint64) error {
	f, err := openVerifiedBlock(path, os.O_RDONLY, devNo)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if offset > math.MaxInt64-integrityFormatSectors*dmSectorSize {
		return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "segment offset past the largest file offset"}
	}
	return unix.Fadvise(int(f.Fd()), int64(offset), integrityFormatSectors*dmSectorSize, unix.FADV_DONTNEED)
}

// openVerifiedBlock opens the volume's path and checks, on the opened file,
// that it is still the block device devNo the target was read from, so a
// path swapped since then is refused with ErrDeviceChanged.
func openVerifiedBlock(path string, flag int, devNo uint64) (*os.File, error) {
	f, err := os.OpenFile(filepath.Clean(path), flag, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	var rdev uint64
	sys, ok := fi.Sys().(*syscall.Stat_t)
	if ok {
		rdev, err = blockRdev(path, &unix.Stat_t{Mode: sys.Mode, Rdev: sys.Rdev})
	}
	if !ok || err != nil || rdev != devNo {
		_ = f.Close()
		return nil, &errs.Error{Kind: ErrDeviceChanged, Detail: "the volume's path no longer names the device its target was read from: " + path}
	}
	return f, nil
}

// pinDevice opens the block node of the mapping info names read-only,
// creating the node when udev has not, and checks the node is info's
// device. The kernel refuses to remove a mapping that is open, so while
// the file stays open the device number names this mapping alone.
func pinDevice(ctx context.Context, name string, info *devmapper.DeviceInfo) (io.Closer, error) {
	if err := sys.ensureNode(ctx, name, info); err != nil {
		return nil, err
	}
	f, err := openVerifiedBlock(dmNodePath(unix.Minor(info.DevNo)), os.O_RDONLY|unix.O_CLOEXEC, info.DevNo)
	if err != nil {
		return nil, &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "open the mapping's device node", Err: err}
	}
	return f, nil
}

// dmNodePath, mapperNodePath and mapperDir build the paths every node
// placement and lookup goes through, so the places that build them cannot
// drift from each other.
func dmNodePath(minor uint32) string    { return dmpkg.NodePath(sys.devDir, minor) }
func mapperNodePath(name string) string { return dmpkg.MapperPath(sys.devDir, name) }
func mapperDir() string                 { return dmpkg.MapperDir(sys.devDir) }

// isOurNode reports whether the node at path is the device info describes.
func isOurNode(path string, info *devmapper.DeviceInfo) bool {
	return dmpkg.IsOurNode(sys.blockNodeRdev, path, info)
}

// pollUntil checks done until true, timeout on sys.clock, or ctx ends, and reports whether done ever did.
func pollUntil(ctx context.Context, timeout, interval time.Duration, done func() bool) (bool, error) {
	return dmpkg.PollUntil(ctx, sys.clock, timeout, interval, done)
}

// retryWhileBusy runs attempt until it stops reporting EBUSY or the budget is spent on sys.clock, and reports how many times it ran.
func retryWhileBusy(ctx context.Context, attempt func() error) (attempts int, err error) {
	return dmpkg.RetryWhileBusy(ctx, sys.clock, attempt)
}

// makeBlockNodeDefault creates a block-device node. It is sys.makeBlockNode's
// default: mknod needs CAP_MKNOD, which an unprivileged unit-test account
// does not have, so tests substitute sys.makeBlockNode instead.
func makeBlockNodeDefault(path string, devNo uint64) error {
	mkdev := unix.Mkdev(unix.Major(devNo), unix.Minor(devNo))
	if mkdev > math.MaxInt {
		return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: fmt.Sprintf("device number %d does not fit a native int", mkdev)}
	}
	return unix.Mknod(path, unix.S_IFBLK|0o660, int(mkdev)) // #nosec G115 -- bounded just above
}

// placeNode replaces the entry at path via internal/dm, mapping an unsafe existing entry to ErrNodeUnverified.
func placeNode(ctx context.Context, path string, create func(tmp string) error) error {
	if err := dmpkg.PlaceNode(ctx, path, create); err != nil {
		if errors.Is(err, dmpkg.ErrNodeUnverified) {
			return &errs.Error{Kind: ErrNodeUnverified, Detail: "replace the device node " + path}
		}
		return err
	}
	return nil
}

// ensureDeviceNode makes /dev/dm-<minor> the block node of info's device, reusing an existing node only if it carries this device's number.
func ensureDeviceNode(ctx context.Context, _ string, info *devmapper.DeviceInfo) error {
	_, minor := unix.Major(info.DevNo), unix.Minor(info.DevNo)
	dmPath := dmNodePath(minor)
	if isOurNode(dmPath, info) {
		return nil
	}
	if err := placeNode(ctx, dmPath, func(tmp string) error { return sys.makeBlockNode(tmp, info.DevNo) }); err != nil {
		return &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "create the device node " + dmPath, Err: err}
	}
	return nil
}

// waitForDeviceReady waits for /dev/mapper/<name> to name info's device, making the entry itself when udev does not.
func waitForDeviceReady(ctx context.Context, name string, info *devmapper.DeviceInfo) error {
	mapperPath := mapperNodePath(name)
	met, err := pollUntil(ctx, dmpkg.DeviceReadyTimeout, dmpkg.DeviceReadyPollInterval, func() bool { return isOurNode(mapperPath, info) })
	if err != nil {
		return err
	}
	if met {
		return nil
	}

	// udev has not made it, or made it and it was replaced. Make it here,
	// pointing at a /dev/dm-N that has itself been verified.
	if err := ensureDeviceNode(ctx, name, info); err != nil {
		return err
	}
	_, minor := unix.Major(info.DevNo), unix.Minor(info.DevNo)
	dmPath := dmNodePath(minor)
	if err := os.MkdirAll(mapperDir(), 0o750); err != nil {
		return &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "create the directory " + mapperDir(), Err: err}
	}
	if err := placeNode(ctx, mapperPath, func(tmp string) error { return os.Symlink(dmPath, tmp) }); err != nil {
		return &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "create the device-mapper symlink " + mapperPath, Err: err}
	}
	if !isOurNode(mapperPath, info) {
		return &errs.Error{Kind: ErrNodeUnverified, Detail: "verify the device-mapper symlink " + mapperPath}
	}
	return nil
}

// removeMappingNodes deletes only the nodes still belonging to the mapping; see dmpkg.RemoveMappingNodes.
func removeMappingNodes(ctx context.Context, name string, info *devmapper.DeviceInfo) {
	dmpkg.RemoveMappingNodes(ctx, sys.devDir, sys.blockNodeRdev, name, info)
}
