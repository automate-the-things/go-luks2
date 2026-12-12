package dmcrypt

import (
	"context"
	"errors"
	"fmt"
	"math"

	devmapper "github.com/anatol/devmapper.go"
	"golang.org/x/sys/unix"

	dmpkg "github.com/jeremyhahn/go-luks2/internal/dm"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	keyringpkg "github.com/jeremyhahn/go-luks2/internal/keyring"
	"github.com/jeremyhahn/go-luks2/internal/reencryptlive"
	"github.com/jeremyhahn/go-luks2/internal/secret"
)

// The online rotation of pkg/luks2 (ReencryptParams.Mapping) drives the
// mapping through this driver: linking pkg/dmcrypt in registers it.
func init() {
	reencryptlive.SetDriver(openLive)
	reencryptlive.SetChecker(checkLive)
}

// liveMapping is the active mapping of an online rotation. devNo is the
// mapping's device number when it was opened: every suspend and reload
// checks that the name still resolves to that device and UUID.
type liveMapping struct {
	name, uuid string
	devNo      uint64
	layout     reencryptlive.Layout
}

// checkLive is the reencryptlive checker: it runs every check openLive runs
// on the mapping, without a key, so a caller can refuse before it changes
// the header.
func checkLive(_ context.Context, name, headerUUID string, t reencryptlive.Target) error {
	_, err := inspectLive(name, headerUUID, t)
	return err
}

// openLive is the reencryptlive driver: it checks the mapping as checkLive
// does and returns it for the run to suspend and reload.
func openLive(_ context.Context, name, headerUUID string, l reencryptlive.Layout) (reencryptlive.Mapping, error) {
	const op = "Reencrypt"
	if err := ValidateName(name); err != nil {
		return nil, errs.At(pkgName, op, "", err)
	}
	if l.Length == 0 || l.Old.SectorSize == 0 || l.New.SectorSize == 0 ||
		l.Length%l.Old.SectorSize != 0 || l.Length%l.New.SectorSize != 0 {
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: fmt.Sprintf("a mapped length of %d bytes that is not a whole number of sectors", l.Length)})
	}
	info, err := inspectLive(name, headerUUID, reencryptlive.Target{Major: l.Major, Minor: l.Minor, Length: l.Length})
	if err != nil {
		return nil, err
	}
	return &liveMapping{name: name, uuid: info.UUID, devNo: info.DevNo, layout: l}, nil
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
	if err := checkLiveDevice(name, t); err != nil {
		return nil, errs.At(pkgName, op, "", err)
	}
	if err := checkSoleHolder(name, info, t); err != nil {
		return nil, errs.At(pkgName, op, "", err)
	}
	return info, nil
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
	if len(table.Devices) == 0 {
		return &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: fmt.Sprintf("the mapping %q has an empty live table, not a mapping of device %s", name, want)}
	}
	for _, d := range table.Devices {
		if d != want {
			return &errs.Error{Kind: errs.ErrInvalidArgument,
				Detail: fmt.Sprintf("the mapping %q maps device %s, not device %s being re-encrypted", name, d, want)}
		}
	}
	if table.Sectors > math.MaxUint64/512 || table.Sectors*512 != t.Length {
		return &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: fmt.Sprintf("the mapping %q maps %d sectors of 512 bytes, not the %d bytes the rotation rewrites", name, table.Sectors, t.Length)}
	}
	return nil
}

// verify checks that the mapping's name still resolves to the device and
// UUID it had when it was opened, so a mapping removed and re-created under
// the same name during the run is never suspended or reloaded.
func (m *liveMapping) verify() error {
	info, err := sys.infoByName(m.name)
	if err != nil {
		if dmpkg.IsNoSuchDevice(err) {
			return &errs.Error{Kind: ErrNotActive, Detail: fmt.Sprintf("the mapping %q went away during the rotation", m.name), Err: err}
		}
		return &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "inspect the mapping", Err: err}
	}
	if info.UUID != m.uuid || info.DevNo != m.devNo {
		return &errs.Error{Kind: ErrDeviceChanged,
			Detail: fmt.Sprintf("the mapping %q is no longer the device the rotation opened", m.name)}
	}
	return nil
}

// Suspend suspends the mapping, after checking it is still the device the
// rotation opened; the kernel flushes the I/O in flight first.
func (m *liveMapping) Suspend(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return errs.At(pkgName, "Reencrypt", "", err)
	}
	if err := m.verify(); err != nil {
		return errs.At(pkgName, "Reencrypt", "", err)
	}
	if err := sys.suspend(m.name); err != nil {
		return errs.At(pkgName, "Reencrypt", "", &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "suspend the mapping", Err: err})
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
	if err := m.verify(); err != nil {
		return errs.At(pkgName, op, "", err)
	}
	tables, err := m.load(ctx, min(done, m.layout.Length))
	if err != nil {
		return errs.At(pkgName, op, "", err)
	}
	if err := sys.resume(m.name); err != nil {
		return errs.At(pkgName, op, "", &errs.Error{Kind: dmKind(err, errs.ErrIO),
			Detail: fmt.Sprintf("resume the mapping with its %d-target table", tables), Err: err})
	}
	return nil
}

// load loads the table for done and returns its number of targets. Each
// key goes to the kernel through the keyring and leaves it before load
// returns, as in Activate.
func (m *liveMapping) load(ctx context.Context, done uint64) (int, error) {
	l := m.layout
	backend := fmt.Sprintf("%d:%d", l.Major, l.Minor)
	var tables []devmapper.Table
	err := keyringpkg.RunOnDiscardedThread(func() (err error) {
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
				tables = append(tables, devmapper.CryptTable{
					Start:         start,
					Length:        length,
					BackendDevice: backend,
					BackendOffset: l.Offset + start,
					Encryption:    side.Cipher,
					KeyID:         entry.TableKeyID(),
					IVTweak:       side.IVTweak + start/dmSectorSize,
					SectorSize:    side.SectorSize,
					Flags:         l.Flags,
				})
				return nil
			})
		}
		if done > 0 {
			if err := add(l.New, "-new", 0, done); err != nil {
				return err
			}
		}
		if done < l.Length {
			if err := add(l.Old, "-old", done, l.Length-done); err != nil {
				return err
			}
		}
		if err := sys.load(m.name, tables...); err != nil {
			return &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "load the reencryption table", Err: err}
		}
		return nil
	})
	return len(tables), err
}
