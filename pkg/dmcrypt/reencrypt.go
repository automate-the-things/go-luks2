package dmcrypt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"

	devmapper "github.com/anatol/devmapper.go"
	"golang.org/x/sys/unix"

	dmpkg "github.com/jeremyhahn/go-luks2/internal/dm"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	keyringpkg "github.com/jeremyhahn/go-luks2/internal/keyring"
	"github.com/jeremyhahn/go-luks2/internal/reencryptlive"
	"github.com/jeremyhahn/go-luks2/internal/secret"
)

// pkg/luks2's rotation engine drives a live mapping through this driver:
// linking pkg/dmcrypt in registers it. Only this module can ask for such a
// run (reencryptlive.WithMapping); the public API rotates inactive volumes.
//
// The driver checks a pending table (checkOwnLoad) and resumes it in two
// ioctls, and the kernel offers no step that does both: a process with
// CAP_SYS_ADMIN that replaces the pending table in between has its table
// resumed. checkOwnLive detects that afterwards and fails the run with the
// mapping suspended again; it cannot undo I/O the foreign table served.
func init() {
	reencryptlive.SetDriver(openLive)
	reencryptlive.SetChecker(checkLive)
}

// liveMapping is the active mapping of an online rotation. devNo is the
// mapping's device number when it was opened: every suspend and reload
// checks that the name still resolves to that device and UUID.
//
// pin is the mapping's block node, held open from openLive to Close: the
// kernel refuses to remove an open mapping, so devNo cannot pass to
// another one during the run, and suspend, load and resume address the
// device by devNo, never by its name.
type liveMapping struct {
	name, uuid string
	devNo      uint64
	layout     reencryptlive.Layout
	pin        io.Closer
	// mayFindSuspended is set for the recovery of an interrupted run until
	// its first Suspend: that suspension may be the one the run left. Any
	// later one, or any on a fresh run, is someone else's.
	mayFindSuspended bool
	// restorable is set while the mapping is suspended by this driver's own
	// Suspend, over the live table it was running on: Restore may resume it.
	restorable bool
}

// layoutTarget is what the mapping of l must already be: the segment's device,
// offset and mapped length.
func layoutTarget(l reencryptlive.Layout) reencryptlive.Target {
	side := func(s reencryptlive.Side) reencryptlive.Crypt {
		c := reencryptlive.Crypt{Cipher: s.Cipher, IVTweak: s.IVTweak, SectorSize: s.SectorSize}
		if s.Key != nil {
			c.KeySize = s.Key.Size()
		}
		return c
	}
	return reencryptlive.Target{Major: l.Major, Minor: l.Minor, Offset: l.Offset, Length: l.Length,
		Old: side(l.Old), New: side(l.New), Flags: l.Flags, Resume: l.Resume}
}

// joinAnonymousSessionRing makes the calling thread join a new anonymous
// session keyring (KEYCTL_JOIN_SESSION_KEYRING with a NULL name; a named one
// could be shared). Credentials are per thread, so only a discarded thread
// may call it.
func joinAnonymousSessionRing() error {
	_, _, errno := unix.Syscall(unix.SYS_KEYCTL, unix.KEYCTL_JOIN_SESSION_KEYRING, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// probeKeyring runs, for the two keys of t, the keyring calls a table load
// makes: it joins a private session keyring, adds an entry of each key's size
// and description, and releases it. The entries hold zeros, not the keys. A
// keyring the kernel, a quota or a policy refuses is so found while the
// mapping still runs and the header is as it was, not at the first load.
func probeKeyring(ctx context.Context, uuid string, t reencryptlive.Target) error {
	return keyringpkg.RunOnDiscardedThread(func() (err error) {
		if err := sys.joinSessionRing(); err != nil {
			return classifyKeyringErr(keyringpkg.Failure("join a private session keyring for the table load", err))
		}
		var entries []*keyringpkg.VolumeKey
		defer func() {
			for _, e := range entries {
				err = errors.Join(err, classifyKeyringErr(e.Release(sys.keyring)))
			}
		}()
		for _, k := range []struct {
			tag  string
			size int
		}{{newKeyTag, t.New.KeySize}, {oldKeyTag, t.Old.KeySize}} {
			if k.size <= 0 {
				return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "a rotation side with no key size"}
			}
			entry, err := keyringpkg.AddVolumeKey(ctx, sys.keyring, uuid+k.tag, make([]byte, k.size))
			if err != nil {
				return classifyKeyringErr(err)
			}
			entries = append(entries, entry)
		}
		return nil
	})
}

// newKeyTag and oldKeyTag follow the mapping's UUID in the description of the
// keyring entry of each side.
const (
	newKeyTag = "-new"
	oldKeyTag = "-old"
)

// checkLive is the reencryptlive checker: it runs every check openLive runs
// on the mapping, without a key, so a caller can refuse before it changes
// the header.
func checkLive(ctx context.Context, name, headerUUID string, t reencryptlive.Target) error {
	info, err := inspectLive(name, headerUUID, t)
	if err != nil {
		return err
	}
	// Only the recovery of an interrupted run may find the mapping
	// suspended: on a fresh start the suspension is an administrator's,
	// and the run's first reload would release its queued I/O.
	if !t.Resume && info.Flags&unix.DM_SUSPEND_FLAG != 0 {
		return errs.At(pkgName, "Reencrypt", "", &errs.Error{Kind: ErrBusy,
			Detail: fmt.Sprintf("the mapping %q is suspended and no rotation was interrupted: resume it before a rotation starts", name)})
	}
	if err := probeKeyring(ctx, info.UUID, t); err != nil {
		return errs.At(pkgName, "Reencrypt", "", err)
	}
	return nil
}

// CheckDestination loads the table of a finished rotation, the whole segment
// under the new key, into the mapping's inactive slot and clears it. The load
// is where the kernel sets the cipher up with the real key; the live table and
// the mapping's I/O are not touched. The slot is cleared whatever the load
// returned: a later resume of the mapping, by anyone, would activate it.
func (m *liveMapping) CheckDestination(ctx context.Context) error {
	const op = "Reencrypt"
	info, err := m.verify()
	if err == nil {
		err = m.discardOwnPendingTable(info)
	}
	if err != nil {
		return errs.At(pkgName, op, "", err)
	}
	if _, err = m.load(ctx, m.layout.Length); err != nil {
		err = &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "the kernel does not accept the destination table", Err: err}
	}
	if cerr := m.clearDestination(); cerr != nil {
		err = errors.Join(err, cerr)
	}
	if err != nil {
		return errs.At(pkgName, op, "", err)
	}
	return nil
}

// clearDestination clears the table CheckDestination loaded. A table of any
// other shape is another manager's: it is refused and left in place.
func (m *liveMapping) clearDestination() error {
	info, err := m.verify()
	if err != nil || checkNoPendingTable(m.name, info) == nil {
		return err
	}
	own, err := ownPendingTable(m.name, info, layoutTarget(m.layout), &m.layout.Length)
	if err != nil {
		return err
	}
	if !own {
		return checkNoPendingTable(m.name, info)
	}
	return m.clearPending()
}

// clearPending clears the mapping's inactive slot and checks it is empty.
func (m *liveMapping) clearPending() error {
	if err := sys.clearDev(m.devNo); err != nil {
		return &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "discard the pending table a rotation loaded", Err: err}
	}
	after, err := m.verify()
	if err != nil {
		return err
	}
	return checkNoPendingTable(m.name, after)
}

// openLive is the reencryptlive driver: it checks the mapping as checkLive
// does and returns it for the run to suspend and reload. It changes nothing:
// the pending table of an interrupted run is only checked here, and
// discarded at the first Suspend.
func openLive(ctx context.Context, name, headerUUID string, l reencryptlive.Layout) (reencryptlive.Mapping, error) {
	const op = "Reencrypt"
	if err := ValidateName(name); err != nil {
		return nil, errs.At(pkgName, op, "", err)
	}
	if l.Length == 0 || l.Old.SectorSize == 0 || l.New.SectorSize == 0 ||
		l.Length%l.Old.SectorSize != 0 || l.Length%l.New.SectorSize != 0 {
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: fmt.Sprintf("a mapped length of %d bytes that is not a whole number of sectors", l.Length)})
	}
	info, err := inspectLive(name, headerUUID, layoutTarget(l))
	if err != nil {
		return nil, err
	}
	m := &liveMapping{name: name, uuid: info.UUID, devNo: info.DevNo, layout: l, mayFindSuspended: l.Resume}
	pin, err := sys.pinDevice(ctx, name, info)
	if err != nil {
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "pin the mapping open for the rotation", Err: err})
	}
	m.pin = pin
	// The name may have moved to another device between the checks and the
	// open: the pinned device must still be the mapping that was checked.
	now, err := m.verify()
	if err != nil {
		return nil, errs.At(pkgName, op, "", errors.Join(err, m.Close()))
	}
	t := layoutTarget(l)
	if err := checkPendingTable(name, now, t, &l.Done); err != nil {
		return nil, errs.At(pkgName, op, "", errors.Join(err, m.Close()))
	}
	if err := probeKeyring(ctx, m.uuid, t); err != nil {
		return nil, errs.At(pkgName, op, "", errors.Join(err, m.Close()))
	}
	return m, nil
}

// discardOwnPendingTable clears a pending table checkPendingTable accepts:
// the run that loaded it died between its DM_TABLE_LOAD and the resume, and
// the recovery loads the table its checkpoint calls for, or between the load
// and the clear of CheckDestination. Clearing activates nothing; a pending table of any
// other shape is refused and left in place.
func (m *liveMapping) discardOwnPendingTable(info *devmapper.DeviceInfo) error {
	if checkNoPendingTable(m.name, info) == nil {
		return nil
	}
	if err := checkPendingTable(m.name, info, layoutTarget(m.layout), &m.layout.Done); err != nil {
		return err
	}
	return m.clearPending()
}

// Close releases the pin; the mapping's device number is free to be
// reused once it is closed. Closing twice is a no-op.
func (m *liveMapping) Close() error {
	pin := m.pin
	m.pin = nil
	if pin == nil {
		return nil
	}
	if err := pin.Close(); err != nil {
		return &errs.Error{Kind: errs.ErrIO, Detail: fmt.Sprintf("close the pinned mapping %q", m.name), Err: err}
	}
	return nil
}

// inspectLive checks that name is the volume's active mapping (its UUID is
// the one Activate gives the header's UUID), that its live table maps only
// t's device over exactly t.Length bytes, so no reload resizes the device
// under a mounted filesystem, and that it is the device's only holder: no
// other mapping, of this tool or another, is stacked on the device and
// keeps using the old key over re-encrypted zones. A mount or an exclusive
// open of the device itself is already refused by the mapping's claim.
func inspectLive(name, headerUUID string, t reencryptlive.Target) (*devmapper.DeviceInfo, error) {
	const op = "Reencrypt"
	if err := ValidateName(name); err != nil {
		return nil, errs.At(pkgName, op, "", err)
	}
	info, err := sys.infoByName(name)
	if err != nil {
		if dmpkg.IsNoSuchDevice(err) {
			return nil, errs.At(pkgName, op, "", &errs.Error{Kind: ErrNotActive,
				Detail: fmt.Sprintf("no active mapping %q to reencrypt online", name), Err: err})
		}
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "inspect the mapping", Err: err})
	}
	if uuid := mappingUUID(headerUUID, name); info.UUID != uuid {
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: fmt.Sprintf("the mapping %q is not this volume's: its device-mapper UUID is %q", name, info.UUID)})
	}
	if err := checkPendingTable(name, info, t, nil); err != nil {
		return nil, errs.At(pkgName, op, "", err)
	}
	if err := checkLiveDevice(name, t); err != nil {
		return nil, errs.At(pkgName, op, "", err)
	}
	if err := checkSoleHolder(name, info, t); err != nil {
		return nil, errs.At(pkgName, op, "", err)
	}
	return info, nil
}

// wholeSectors reports whether n bytes are whole sectors of size bytes; a
// zero size (no sector size recorded) constrains nothing.
func wholeSectors(n, size uint64) bool {
	return size == 0 || n%size == 0
}

// checkNoPendingTable refuses a mapping with a table loaded in its inactive
// slot. Under the device-mapper ABI a resume promotes the inactive table and
// destroys the live one, so any resume this driver issued would put another
// party's pending reload into effect: a rotation never takes ownership of,
// nor resumes, a mapping whose next table it did not load.
func checkNoPendingTable(name string, info *devmapper.DeviceInfo) error {
	if info.Flags&unix.DM_INACTIVE_PRESENT_FLAG != 0 {
		return &errs.Error{Kind: ErrBusy,
			Detail: fmt.Sprintf("the mapping %q has a table pending in its inactive slot: a resume would activate it", name)}
	}
	return nil
}

// checkPendingTable is checkNoPendingTable, except for a table only a
// rotation that died can have left, which the next one discards before it
// loads its own. On the recovery of an interrupted run a suspended mapping may
// carry the run's own table for the recorded prefix: the run died between
// DM_TABLE_LOAD and the resume. A running mapping, or one under recovery, may
// carry the table CheckDestination loads, the whole segment under the new key:
// that run died before it cleared the slot. A pending table of any other
// shape is still refused.
func checkPendingTable(name string, info *devmapper.DeviceInfo, t reencryptlive.Target, done *uint64) error {
	err := checkNoPendingTable(name, info)
	if err == nil {
		return nil
	}
	suspended := info.Flags&unix.DM_SUSPEND_FLAG != 0
	if suspended && !t.Resume {
		return err
	}
	own, terr := ownPendingTable(name, info, t, &t.Length)
	if terr == nil && !own && suspended {
		own, terr = ownPendingTable(name, info, t, done)
	}
	if terr != nil {
		return errors.Join(err, terr)
	}
	if !own {
		return err
	}
	return nil
}

// ownPendingTable reports whether the table in name's inactive slot is one
// a reload of t writes: read-write, exactly t.Length bytes of t's device
// from the segment's sector of the same number, a prefix under the new
// key and the rest under the old one.
func ownPendingTable(name string, info *devmapper.DeviceInfo, t reencryptlive.Target, done *uint64) (bool, error) {
	table, err := sys.inactiveTable(name)
	if err != nil {
		return false, &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "read the mapping's pending table", Err: err}
	}
	return ownTable(table, info.UUID, t, done), nil
}

// ownTable reports whether table is one a reload of t writes for the mapping
// with this UUID, and, with done, the one for that boundary.
func ownTable(table dmpkg.LiveTable, uuid string, t reencryptlive.Target, done *uint64) bool {
	if table.ReadOnly || len(table.Targets) == 0 || len(table.Targets) > 2 || t.Offset%dmSectorSize != 0 ||
		table.Sectors > math.MaxUint64/512 || table.Sectors*512 != t.Length {
		return false
	}
	want := fmt.Sprintf("%d:%d", t.Major, t.Minor)
	base := t.Offset / dmSectorSize
	// The run's keys are keyring entries named for the mapping's UUID and
	// the side (load): a table under any other key is someone else's,
	// however alike its parameters. The whole reference is compared, the
	// key's size and type included.
	keyOf := func(tg dmpkg.LiveTarget, size int, tag string) bool {
		want := keyringpkg.VolumeKey{KeySize: size, Description: keyringpkg.Description(uuid + tag)}
		return size > 0 && tg.KeyRef == want.TableKeyID()
	}
	var next uint64
	for i, tg := range table.Targets {
		if tg.Device != want || tg.Start != next || tg.Offset != base+tg.Start {
			return false
		}
		isNew := reloadWrites(tg, t.New, t.Flags) && keyOf(tg, t.New.KeySize, newKeyTag)
		isOld := reloadWrites(tg, t.Old, t.Flags) && keyOf(tg, t.Old.KeySize, oldKeyTag)
		switch {
		case len(table.Targets) == 2 && i == 0 && !isNew, len(table.Targets) == 2 && i == 1 && !isOld:
			return false
		case !isNew && !isOld:
			return false
		}
		if done != nil {
			// The boundary is the prefix the header records: the run
			// commits a checkpoint before it loads that checkpoint's table.
			if end := (tg.Start + tg.Length) * 512; isNew && end != *done || !isNew && tg.Start*512 != *done {
				return false
			}
		}
		next += tg.Length
	}
	return next == table.Sectors
}

// checkSoleHolder requires the mapping to be the only device stacked on
// t's device.
func checkSoleHolder(name string, info *devmapper.DeviceInfo, t reencryptlive.Target) error {
	holders, err := sys.holders(t.Major, t.Minor)
	if err != nil {
		return &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "list the device's holders", Err: err}
	}
	want := fmt.Sprintf("dm-%d", unix.Minor(info.DevNo))
	if len(holders) != 1 || holders[0] != want {
		return &errs.Error{Kind: ErrBusy,
			Detail: fmt.Sprintf("device %d:%d is held by %q, not by the mapping %q (%s) alone", t.Major, t.Minor, holders, name, want)}
	}
	return nil
}

// checkLiveDevice refuses a mapping whose live table is not, in every
// target, a mapping of the device being re-encrypted: a mapping carrying
// this volume's UUID over another device (a stale table, a copy of the
// volume) must not be suspended and reloaded onto this one. It also refuses
// a table whose length is not t.Length: a reload of another length would
// resize the device under whatever uses it.
func checkLiveDevice(name string, t reencryptlive.Target) error {
	table, err := sys.liveTable(name)
	if err != nil {
		return &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "read the mapping's live table", Err: err}
	}
	want := fmt.Sprintf("%d:%d", t.Major, t.Minor)
	if len(table.Targets) == 0 {
		return &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: fmt.Sprintf("the mapping %q has an empty live table, not a mapping of device %s", name, want)}
	}
	if table.ReadOnly {
		// A reload loads its table read-write: refused rather than turning
		// a read-only mapping writable.
		return &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: fmt.Sprintf("the mapping %q is read-only; online reencryption needs a read-write mapping", name)}
	}
	if t.Offset%dmSectorSize != 0 {
		return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: fmt.Sprintf("a data offset of %d bytes that is not a whole number of sectors", t.Offset)}
	}
	base := t.Offset / dmSectorSize
	for i, tg := range table.Targets {
		if tg.Device != want {
			return &errs.Error{Kind: errs.ErrInvalidArgument,
				Detail: fmt.Sprintf("the mapping %q maps device %s, not device %s being re-encrypted", name, tg.Device, want)}
		}
		// Each logical sector must sit on the segment's sector of the same
		// number: a shifted or reordered table would move the filesystem
		// onto other sectors at the first reload.
		if tg.Start > math.MaxUint64-base || tg.Offset != base+tg.Start {
			return &errs.Error{Kind: errs.ErrInvalidArgument,
				Detail: fmt.Sprintf("target %d of the mapping %q maps logical sector %d to device sector %d, not to %d of the data segment", i, name, tg.Start, tg.Offset, base+tg.Start)}
		}
		if !reloadWrites(tg, t.Old, t.Flags) && !reloadWrites(tg, t.New, t.Flags) {
			return &errs.Error{Kind: errs.ErrInvalidArgument,
				Detail: fmt.Sprintf("target %d of the mapping %q (%s, IV offset %d, options %q) is not the volume's segment under either key with options %q: a reload would change the data or the options it serves", i, name, tg.Cipher, tg.IVOffset, tg.Options, t.Flags)}
		}
	}
	if table.Sectors > math.MaxUint64/512 || table.Sectors*512 != t.Length {
		return &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: fmt.Sprintf("the mapping %q maps %d sectors of 512 bytes, not the %d bytes the rotation rewrites", name, table.Sectors, t.Length)}
	}
	return nil
}

// reloadWrites reports whether tg is the target a reload writes for side c:
// its cipher, its IV offset continuing the segment's sector numbering, and
// exactly the optional parameters the reload passes (the segment's flags,
// then sector_size when it is not 512), in any order.
func reloadWrites(tg dmpkg.LiveTarget, c reencryptlive.Crypt, flags []string) bool {
	if tg.Cipher != c.Cipher || tg.Start > math.MaxUint64-c.IVTweak || tg.IVOffset != c.IVTweak+tg.Start {
		return false
	}
	want := slices.Clone(flags)
	if c.SectorSize != 0 && c.SectorSize != dmSectorSize {
		want = append(want, fmt.Sprintf("sector_size:%d", c.SectorSize))
	}
	got := slices.Clone(tg.Options)
	slices.Sort(want)
	slices.Sort(got)
	return slices.Equal(got, want)
}

// verify checks that the mapping's name still resolves to the device and
// UUID it had when it was opened, so a mapping removed and re-created under
// the same name during the run is never suspended or reloaded.
func (m *liveMapping) verify() (*devmapper.DeviceInfo, error) {
	info, err := sys.infoByName(m.name)
	if err != nil {
		if dmpkg.IsNoSuchDevice(err) {
			return nil, &errs.Error{Kind: ErrNotActive, Detail: fmt.Sprintf("the mapping %q went away during the rotation", m.name), Err: err}
		}
		return nil, &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "inspect the mapping", Err: err}
	}
	if info.UUID != m.uuid || info.DevNo != m.devNo {
		return nil, &errs.Error{Kind: ErrDeviceChanged,
			Detail: fmt.Sprintf("the mapping %q is no longer the device the rotation opened", m.name)}
	}
	return info, nil
}

// Suspend suspends the mapping, after checking it is still the device the
// rotation opened; the kernel flushes the I/O in flight first.
func (m *liveMapping) Suspend(ctx context.Context) error {
	const op = "Reencrypt"
	if err := ctx.Err(); err != nil {
		return errs.At(pkgName, op, "", err)
	}
	before, err := m.verify()
	if err != nil {
		return errs.At(pkgName, op, "", err)
	}
	// A mapping found suspended was left so by an interrupted run, over a
	// zone that may be partly rewritten: only the run's recovery may
	// resume it, under the table recovery establishes.
	wasSuspended := before.Flags&unix.DM_SUSPEND_FLAG != 0
	mayFind := m.mayFindSuspended
	m.mayFindSuspended, m.restorable = false, false
	if mayFind {
		err = m.discardOwnPendingTable(before)
	} else {
		err = checkNoPendingTable(m.name, before)
	}
	if err != nil {
		return errs.At(pkgName, op, "", err)
	}
	if wasSuspended && !mayFind {
		// Not the suspension an interrupted run left: an administrator's,
		// taken during the run. It is left in place; a reload would
		// release the I/O it holds.
		return errs.At(pkgName, op, "", &errs.Error{Kind: ErrBusy,
			Detail: fmt.Sprintf("the mapping %q was suspended by someone else during the rotation; it is left suspended", m.name)})
	}
	if err := sys.suspendDev(m.devNo); err != nil {
		return errs.At(pkgName, op, "", &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "suspend the mapping", Err: err})
	}
	// With the mapping's I/O stopped, the device must still have it as its
	// sole holder and the live table must still map the segment as opened:
	// a mapping stacked since the last zone would write old-key ciphertext
	// over the zone this run is about to rewrite. When this call suspended
	// the mapping, nothing is written yet and a refusal resumes it as it
	// was; a mapping an interrupted run left suspended stays suspended, so
	// no queued write reaches a zone whose recovery has not run.
	info := &devmapper.DeviceInfo{DevNo: m.devNo}
	t := layoutTarget(m.layout)
	if err := errors.Join(checkLiveDevice(m.name, t), checkSoleHolder(m.name, info, t)); err != nil {
		if wasSuspended {
			return errs.At(pkgName, op, "", &errs.Error{Kind: errs.KindOf(err, errs.ErrIO),
				Detail: fmt.Sprintf("the mapping %q stays suspended: an interrupted run left it so", m.name), Err: err})
		}
		// A resume activates whatever table sits in the inactive slot: one
		// loaded since the check above stays pending, and the mapping stays
		// suspended, rather than taking effect on the refused mapping.
		now, verr := m.verify()
		if verr == nil {
			verr = checkNoPendingTable(m.name, now)
		}
		if verr != nil {
			return errs.At(pkgName, op, "", &errs.Error{Kind: errs.KindOf(verr, errs.ErrIO),
				Detail: fmt.Sprintf("the mapping %q stays suspended: no resume activates a table this rotation did not load", m.name), Err: errors.Join(err, verr)})
		}
		if rerr := sys.resumeDev(m.devNo); rerr != nil {
			err = errors.Join(err, &errs.Error{Kind: dmKind(rerr, errs.ErrIO), Detail: "resume the mapping after the refusal", Err: rerr})
		}
		return errs.At(pkgName, op, "", err)
	}
	m.restorable = !wasSuspended
	return nil
}

// Restore resumes the mapping on the live table it ran on until Suspend. It
// is for a run that wrote no data since: a mapping an interrupted run left
// suspended, or one with a table pending, which the resume would activate,
// stays suspended.
func (m *liveMapping) Restore(context.Context) error {
	const op = "Reencrypt"
	if !m.restorable {
		return errs.At(pkgName, op, "", &errs.Error{Kind: ErrBusy,
			Detail: fmt.Sprintf("the mapping %q is not resumed: this rotation did not suspend it over the table it has", m.name)})
	}
	m.restorable = false
	info, err := m.verify()
	if err == nil {
		err = checkNoPendingTable(m.name, info)
	}
	if err != nil {
		return errs.At(pkgName, op, "", err)
	}
	if err := sys.resumeDev(m.devNo); err != nil {
		return errs.At(pkgName, op, "", &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "resume the mapping on the table it had", Err: err})
	}
	return nil
}

// Reload loads the table that maps the first done bytes under the new key
// and the rest under the old one, then resumes the mapping. It is
// cryptsetup's segment layout during a forward reencryption: the new
// segment, then the old one from done, each a dm-crypt target whose IV
// offset continues the segment's sector numbering.
func (m *liveMapping) Reload(ctx context.Context, done uint64) error {
	const op = "Reencrypt"
	if _, err := m.verify(); err != nil {
		return errs.At(pkgName, op, "", err)
	}
	// A boundary past the mapped length, or inside an encryption sector,
	// is no progress a run records: refused before any table goes live,
	// rather than clamped into one that maps old-key sectors under the
	// new key. The mapping stays as it is.
	if l := m.layout; done > l.Length || !wholeSectors(done, l.Old.SectorSize) || !wholeSectors(done, l.New.SectorSize) {
		return errs.At(pkgName, op, "", &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: fmt.Sprintf("a reencrypted prefix of %d bytes is outside the %d-byte mapping or not whole sectors", done, l.Length)})
	}
	tables, err := m.load(ctx, done)
	if err != nil {
		return errs.At(pkgName, op, "", err)
	}
	// DM_TABLE_LOAD and the resume are two calls, and the kernel reserves
	// the inactive slot to no one in between: a table another manager
	// loaded since would be the one the resume activates. The pending
	// table must still be this load's (its extents, parameters, key
	// references and boundary) right before the resume; otherwise the
	// mapping stays suspended with that table pending, and nothing this
	// rotation did not load goes live.
	if err := m.checkOwnLoad(done); err != nil {
		return errs.At(pkgName, op, "", err)
	}
	m.restorable = false
	if err := sys.resumeDev(m.devNo); err != nil {
		return errs.At(pkgName, op, "", &errs.Error{Kind: dmKind(err, errs.ErrIO),
			Detail: fmt.Sprintf("resume the mapping with its %d-target table", tables), Err: err})
	}
	if err := m.checkOwnLive(done); err != nil {
		return errs.At(pkgName, op, "", err)
	}
	return nil
}

// checkOwnLive checks, right after a resume, that the table it activated is
// the one load wrote for done. A table another manager loaded between
// checkOwnLoad and the resume went live instead: the kernel offers no way to
// exclude that, so it is detected here, and the mapping is suspended again
// before the run writes another zone.
func (m *liveMapping) checkOwnLive(done uint64) error {
	table, err := sys.liveTable(m.name)
	switch {
	case err != nil:
		err = &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "read the table the resume activated", Err: err}
	case ownTable(table, m.uuid, layoutTarget(m.layout), &done):
		return nil
	default:
		err = &errs.Error{Kind: ErrBusy, Detail: fmt.Sprintf(
			"the resume of the mapping %q activated a table this rotation did not load: another manager loaded it in between", m.name)}
	}
	if serr := sys.suspendDev(m.devNo); serr != nil {
		return errors.Join(err, &errs.Error{Kind: dmKind(serr, errs.ErrIO), Detail: "suspend the mapping again; it is running on that table", Err: serr})
	}
	return err
}

// checkOwnLoad refuses a resume unless the table pending on the suspended
// mapping is the one load just put there for done.
func (m *liveMapping) checkOwnLoad(done uint64) error {
	info, err := m.verify()
	if err != nil {
		return err
	}
	t := layoutTarget(m.layout)
	own, err := ownPendingTable(m.name, info, t, &done)
	if err != nil {
		return err
	}
	if !own || info.Flags&unix.DM_INACTIVE_PRESENT_FLAG == 0 {
		return &errs.Error{Kind: ErrBusy, Detail: fmt.Sprintf(
			"the table pending on the mapping %q is not the one this rotation loaded: another manager changed it; the mapping stays suspended and nothing was resumed", m.name)}
	}
	return nil
}

// load loads the table for done and returns its number of targets. Each
// key goes to the kernel through the keyring and leaves it before load
// returns, as in Activate.
func (m *liveMapping) load(ctx context.Context, done uint64) (int, error) {
	l := m.layout
	backend := fmt.Sprintf("%d:%d", l.Major, l.Minor)
	var tables []dmpkg.CryptTarget
	err := keyringpkg.RunOnDiscardedThread(func() (err error) {
		// A fresh anonymous session keyring for this thread alone: the keys
		// added below die with the thread, or with the process if it is
		// killed before their release, so no leftover entry in a shared
		// session keyring blocks the next load under the same description.
		if err := sys.joinSessionRing(); err != nil {
			return classifyKeyringErr(keyringpkg.Failure("join a private session keyring for the table load", err))
		}
		var entries []*keyringpkg.VolumeKey
		defer func() {
			for _, e := range entries {
				err = errors.Join(err, classifyKeyringErr(e.Release(sys.keyring)))
			}
		}()
		add := func(side reencryptlive.Side, tag string, start, length uint64) error {
			return secret.Borrow("Reencrypt", side.Key, func(b []byte) error {
				entry, err := keyringpkg.AddVolumeKey(ctx, sys.keyring, m.uuid+tag, b)
				if err != nil {
					return classifyKeyringErr(err)
				}
				entries = append(entries, entry)
				tables = append(tables, dmpkg.CryptTarget{
					Start:         start,
					Length:        length,
					BackendDevice: backend,
					BackendOffset: l.Offset + start,
					Cipher:        side.Cipher,
					KeyID:         entry.TableKeyID(),
					IVOffset:      side.IVTweak + start/dmSectorSize,
					SectorSize:    side.SectorSize,
					Flags:         l.Flags,
				})
				return nil
			})
		}
		if done > 0 {
			if err := add(l.New, newKeyTag, 0, done); err != nil {
				return err
			}
		}
		if done < l.Length {
			if err := add(l.Old, oldKeyTag, done, l.Length-done); err != nil {
				return err
			}
		}
		// A load replaces a pending table without a word: one another
		// manager loaded since the suspend is looked for right before it.
		info, err := m.verify()
		if err == nil {
			err = checkNoPendingTable(m.name, info)
		}
		if err != nil {
			return err
		}
		if err := sys.loadDev(m.devNo, tables...); err != nil {
			return &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "load the reencryption table", Err: err}
		}
		return nil
	})
	return len(tables), err
}
