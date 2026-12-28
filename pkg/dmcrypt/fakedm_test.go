// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package dmcrypt

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/anatol/devmapper.go"
	"golang.org/x/sys/unix"

	dmpkg "github.com/jeremyhahn/go-luks2/internal/dm"
)

// fakeDeviceMapper records dm operations against the seams in sys and can be told to fail any of them.
type fakeDeviceMapper struct {
	// targets is the live dm state: name -> uuid.
	targets map[string]string

	// devNos is each target's device number, set by create. A target a
	// test put in targets directly has fakeDefaultDevNo.
	devNos  map[string]uint64
	nextDev uint64

	createErr  error
	loadErr    error
	suspendErr error
	// suspended records each name handed to suspend.
	suspended []string
	// tableDevs and tableSectors are the backing device list and the length
	// in sectors liveTable reports per name; tableErr fails it.
	tableDevs    map[string][]string
	tableSectors map[string]uint64
	// tableBase is the device sector the table's logical sector 0 maps to;
	// tableTargets, when set for a name, replaces the targets derived from
	// tableDevs (one equal share each, contiguous from tableBase); and
	// tableReadOnly marks a read-only live table.
	tableBase map[string]uint64
	// resumed lists every mapping resumed.
	resumed       []string
	tableTargets  map[string][]dmpkg.LiveTarget
	tableReadOnly map[string]bool
	// tableCrypt is the crypt template of the derived targets: its cipher,
	// options and the IV offset of sector 0 (each target's IV offset
	// continues from it).
	tableCrypt map[string]dmpkg.LiveTarget
	tableErr   error
	// holderOf is the holder list holders reports per "major:minor";
	// holdersErr fails it.
	holderOf   map[string][]string
	holdersErr error
	resumeErr  error
	nodeErr    error
	readyErr   error
	removeErr  error

	// infoErr, when set, is returned by infoByName instead of consulting targets.
	infoErr error
	// infoFlags are the DM_*_FLAG bits infoByName reports per name.
	infoFlags map[string]uint32

	created  []string
	removed  []string
	inspects int

	// refuseCipher makes loadDev fail for a table with that cipher, as a
	// kernel without it does.
	refuseCipher string

	// loaded records the tables handed to load.
	loaded []devmapper.Table

	// onLoad, when set, runs inside load, so a test can observe state that
	// exists only for the duration of the activation call.
	onLoad func(name, uuid string, tables []devmapper.Table)

	// readyInfo records the identity waitReady was asked to wait for.
	readyInfo *devmapper.DeviceInfo

	// integrityLoaded records the dm-integrity tables handed to
	// loadIntegrity, by device name; integrityLoadErr fails that load.
	integrityLoaded  map[string]dmpkg.IntegrityTable
	integrityLoadErr error

	// superblock is what readIntegritySuperblock returns (superblockErr
	// fails it); superblockRead records the device and offset asked for.
	superblock     []byte
	superblockErr  error
	superblockRead []uint64

	// loadedDevs, suspendedDevs and resumedDevs record the device number
	// each by-number load, suspend and resume addressed; the fake resolves
	// it to the mapping that has that number now.
	loadedDevs, suspendedDevs, resumedDevs []uint64
	// pinned counts the open pins per device number (pinErr fails a pin);
	// remove refuses a pinned device, as the kernel refuses an open one.
	pinned map[uint64]int
	pinErr error
	onPin  func()
	unpins int

	// inactive is the table inactiveTable reports pending per name;
	// cleared records each device number clearDev addressed, which drops
	// the name's pending table and its DM_INACTIVE_PRESENT_FLAG.
	inactive map[string]dmpkg.LiveTable
	cleared  []uint64
	// promoted is the table a resume moved from the inactive slot to the
	// live one, per name: liveTable reports it from then on. onResume, when
	// set, runs inside a resume before that move.
	promoted map[string]dmpkg.LiveTable
	onResume func()
}

// nameOfDev is the mapping whose device number is devNo now, or ENXIO.
func (f *fakeDeviceMapper) nameOfDev(op string, devNo uint64) (string, error) {
	var found []string
	for name := range f.targets {
		if f.devNoOf(name) == devNo {
			found = append(found, name)
		}
	}
	if len(found) != 1 {
		return "", os.NewSyscallError("dm ioctl "+op, unix.ENXIO)
	}
	return found[0], nil
}

// fakePin is one open pin of the fake.
type fakePin struct {
	f     *fakeDeviceMapper
	devNo uint64
	done  bool
}

func (p *fakePin) Close() error {
	if !p.done {
		p.done = true
		p.f.pinned[p.devNo]--
		p.f.unpins++
	}
	return nil
}

// fakeDefaultDevNo is the device number of a target a test placed directly.
const fakeDefaultDevNo = 0xfe00

func newFakeDeviceMapper() *fakeDeviceMapper {
	return &fakeDeviceMapper{targets: map[string]string{}, devNos: map[string]uint64{}, nextDev: 0xfe10}
}

func (f *fakeDeviceMapper) devNoOf(name string) uint64 {
	if devNo, ok := f.devNos[name]; ok {
		return devNo
	}
	return fakeDefaultDevNo
}

// setFlags sets and clears DM_*_FLAG bits infoByName reports for name.
func (f *fakeDeviceMapper) setFlags(name string, set, clear uint32) {
	if f.infoFlags == nil {
		f.infoFlags = map[string]uint32{}
	}
	f.infoFlags[name] = f.infoFlags[name]&^clear | set
}

// pend puts targets in name's inactive slot as the kernel reports them
// back (512-byte sectors, keyring key reference, optional parameters), as a
// DM_TABLE_LOAD does.
func (f *fakeDeviceMapper) pend(name string, targets []dmpkg.CryptTarget) {
	table := dmpkg.LiveTable{}
	for _, c := range targets {
		opts := slices.Clone(c.Flags)
		if c.SectorSize != 0 && c.SectorSize != 512 {
			opts = append(opts, fmt.Sprintf("sector_size:%d", c.SectorSize))
		}
		table.Devices = append(table.Devices, c.BackendDevice)
		table.Targets = append(table.Targets, dmpkg.LiveTarget{Start: c.Start / 512, Length: c.Length / 512, Device: c.BackendDevice,
			Offset: c.BackendOffset / 512, Cipher: c.Cipher, IVOffset: c.IVOffset, Options: opts, KeyRef: c.KeyID})
		table.Sectors += c.Length / 512
	}
	if f.inactive == nil {
		f.inactive = map[string]dmpkg.LiveTable{}
	}
	f.inactive[name] = table
	f.setFlags(name, unix.DM_INACTIVE_PRESENT_FLAG, 0)
}

// install replaces the device-mapper seams for the duration of one test.
func (f *fakeDeviceMapper) install(t *testing.T) {
	t.Helper()

	previous := sys
	t.Cleanup(func() { sys = previous })

	sys.create = func(_ context.Context, name, uuid string) (uint64, error) {
		if f.createErr != nil {
			return 0, f.createErr
		}
		if _, exists := f.targets[name]; exists {
			// What the kernel does: a create against a name in use fails.
			return 0, os.NewSyscallError("dm ioctl DM_DEV_CREATE", unix.EBUSY)
		}
		// What the kernel stores: a C string of at most 128 bytes.
		if i := strings.IndexByte(uuid, 0); i >= 0 {
			uuid = uuid[:i]
		}
		if len(uuid) > dmUUIDMaxLength {
			uuid = uuid[:dmUUIDMaxLength]
		}
		f.targets[name] = uuid
		f.devNos[name] = f.nextDev
		f.nextDev++
		f.created = append(f.created, name)
		return f.devNos[name], nil
	}
	sys.load = func(name string, tables ...devmapper.Table) error {
		for _, table := range tables {
			f.loaded = append(f.loaded, snapshotTable(table))
		}
		if f.onLoad != nil {
			f.onLoad(name, f.targets[name], tables)
		}
		return f.loadErr
	}
	sys.liveTable = func(name string) (dmpkg.LiveTable, error) {
		if f.tableErr != nil {
			return dmpkg.LiveTable{}, f.tableErr
		}
		if table, ok := f.promoted[name]; ok {
			return table, nil
		}
		devs, sectors := f.tableDevs[name], f.tableSectors[name]
		targets, ok := f.tableTargets[name]
		if !ok {
			var start uint64
			for i, d := range devs {
				length := sectors / uint64(len(devs))
				if i == len(devs)-1 {
					length = sectors - start
				}
				c := f.tableCrypt[name]
				targets = append(targets, dmpkg.LiveTarget{Start: start, Length: length, Device: d, Offset: f.tableBase[name] + start,
					Cipher: c.Cipher, IVOffset: c.IVOffset + start, Options: c.Options})
				start += length
			}
		}
		return dmpkg.LiveTable{Devices: devs, Targets: targets, Sectors: sectors, ReadOnly: f.tableReadOnly[name]}, nil
	}
	sys.inactiveTable = func(name string) (dmpkg.LiveTable, error) {
		return f.inactive[name], nil
	}
	sys.clearDev = func(devNo uint64) error {
		f.cleared = append(f.cleared, devNo)
		name, err := f.nameOfDev("DM_TABLE_CLEAR", devNo)
		if err != nil {
			return err
		}
		delete(f.inactive, name)
		f.infoFlags[name] &^= unix.DM_INACTIVE_PRESENT_FLAG
		return nil
	}
	sys.holders = func(major, minor uint32) ([]string, error) {
		if f.holdersErr != nil {
			return nil, f.holdersErr
		}
		return f.holderOf[fmt.Sprintf("%d:%d", major, minor)], nil
	}
	sys.suspend = func(name string) error {
		f.suspended = append(f.suspended, name)
		return f.suspendErr
	}
	sys.loadIntegrity = func(name string, table dmpkg.IntegrityTable) error {
		if f.integrityLoaded == nil {
			f.integrityLoaded = map[string]dmpkg.IntegrityTable{}
		}
		f.integrityLoaded[name] = table
		return f.integrityLoadErr
	}
	sys.readIntegritySuperblock = func(_ string, devNo, offset uint64) ([]byte, error) {
		f.superblockRead = append(f.superblockRead, devNo, offset)
		return f.superblock, f.superblockErr
	}
	sys.dropCachedSuperblock = func(string, uint64, uint64) error { return nil }
	sys.resume = func(name string) error {
		f.resumed = append(f.resumed, name)
		return f.resumeErr
	}
	sys.infoByName = func(name string) (*devmapper.DeviceInfo, error) {
		f.inspects++
		if f.infoErr != nil {
			return nil, f.infoErr
		}
		uuid, exists := f.targets[name]
		if !exists {
			return nil, os.NewSyscallError("dm ioctl", unix.ENXIO)
		}
		return &devmapper.DeviceInfo{Name: name, UUID: uuid, DevNo: f.devNoOf(name), Flags: f.infoFlags[name]}, nil
	}
	sys.remove = func(name string) error {
		f.removed = append(f.removed, name)
		if f.removeErr != nil {
			return f.removeErr
		}
		if _, exists := f.targets[name]; exists && f.pinned[f.devNoOf(name)] > 0 {
			return os.NewSyscallError("dm ioctl DM_DEV_REMOVE", unix.EBUSY)
		}
		delete(f.targets, name)
		delete(f.devNos, name)
		return nil
	}
	sys.ensureNode = func(context.Context, string, *devmapper.DeviceInfo) error { return f.nodeErr }
	sys.suspendDev = func(devNo uint64) error {
		f.suspendedDevs = append(f.suspendedDevs, devNo)
		name, err := f.nameOfDev("DM_DEV_SUSPEND", devNo)
		if err != nil {
			return err
		}
		f.suspended = append(f.suspended, name)
		if f.suspendErr == nil {
			f.setFlags(name, unix.DM_SUSPEND_FLAG, 0)
		}
		return f.suspendErr
	}
	sys.resumeDev = func(devNo uint64) error {
		f.resumedDevs = append(f.resumedDevs, devNo)
		name, err := f.nameOfDev("DM_DEV_SUSPEND", devNo)
		if err != nil {
			return err
		}
		f.resumed = append(f.resumed, name)
		if f.resumeErr == nil {
			// The kernel promotes the pending table and runs the device.
			if f.onResume != nil {
				f.onResume()
			}
			if table, ok := f.inactive[name]; ok {
				if f.promoted == nil {
					f.promoted = map[string]dmpkg.LiveTable{}
				}
				f.promoted[name] = table
			}
			delete(f.inactive, name)
			f.setFlags(name, 0, unix.DM_SUSPEND_FLAG|unix.DM_INACTIVE_PRESENT_FLAG)
		}
		return f.resumeErr
	}
	sys.loadDev = func(devNo uint64, targets ...dmpkg.CryptTarget) error {
		f.loadedDevs = append(f.loadedDevs, devNo)
		name, err := f.nameOfDev("DM_TABLE_LOAD", devNo)
		if err != nil {
			return err
		}
		tables := make([]devmapper.Table, 0, len(targets))
		for _, c := range targets {
			if _, err := c.Spec(); err != nil {
				return err
			}
			tables = append(tables, devmapper.CryptTable{Start: c.Start, Length: c.Length, BackendDevice: c.BackendDevice,
				BackendOffset: c.BackendOffset, Encryption: c.Cipher, KeyID: c.KeyID, IVTweak: c.IVOffset,
				SectorSize: c.SectorSize, Flags: c.Flags})
		}
		f.loaded = append(f.loaded, tables...)
		for _, c := range targets {
			if f.refuseCipher != "" && c.Cipher == f.refuseCipher {
				return os.NewSyscallError("dm ioctl DM_TABLE_LOAD", unix.ENOENT)
			}
		}
		if f.loadErr == nil {
			f.pend(name, targets)
		}
		if f.onLoad != nil {
			f.onLoad(name, f.targets[name], tables)
		}
		return f.loadErr
	}
	sys.pinDevice = func(_ context.Context, name string, info *devmapper.DeviceInfo) (io.Closer, error) {
		if f.pinErr != nil {
			return nil, f.pinErr
		}
		if f.pinned == nil {
			f.pinned = map[uint64]int{}
		}
		f.pinned[info.DevNo]++
		if f.onPin != nil {
			f.onPin()
		}
		return &fakePin{f: f, devNo: info.DevNo}, nil
	}
	sys.waitReady = func(_ context.Context, _ string, info *devmapper.DeviceInfo) error {
		f.readyInfo = info
		return f.readyErr
	}
}

// snapshotTable copies a table for later inspection, taking its own copy of
// any key bytes -- the real device-mapper consumes the table inside the
// borrow window and keeps nothing, and a table carrying a live slice read
// after that window closed would be reading unmapped memory.
func snapshotTable(table devmapper.Table) devmapper.Table {
	crypt, ok := table.(devmapper.CryptTable)
	if !ok {
		return table
	}
	crypt.Key = append([]byte(nil), crypt.Key...)
	return crypt
}

// cryptTable returns the single dm-crypt table that was loaded, failing the
// test if the count is anything other than one.
func (f *fakeDeviceMapper) cryptTable(t *testing.T) devmapper.CryptTable {
	t.Helper()

	if len(f.loaded) != 1 {
		t.Fatalf("expected exactly one table to be loaded, got %d", len(f.loaded))
	}
	table, ok := f.loaded[0].(devmapper.CryptTable)
	if !ok {
		t.Fatalf("the loaded table is a %T, not a devmapper.CryptTable", f.loaded[0])
	}
	return table
}

// live reports whether any dm target is still present.
func (f *fakeDeviceMapper) live() []string {
	names := make([]string, 0, len(f.targets))
	for name := range f.targets {
		names = append(names, name)
	}
	return names
}
