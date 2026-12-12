package dmcrypt

import (
	"context"
	"errors"
	"fmt"

	devmapper "github.com/anatol/devmapper.go"

	dmpkg "github.com/jeremyhahn/go-luks2/internal/dm"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	keyringpkg "github.com/jeremyhahn/go-luks2/internal/keyring"
	"github.com/jeremyhahn/go-luks2/internal/reencryptlive"
	"github.com/jeremyhahn/go-luks2/internal/secret"
)

// The online rotation of pkg/luks2 (ReencryptParams.Mapping) drives the
// mapping through this driver: linking pkg/dmcrypt in registers it.
func init() { reencryptlive.SetDriver(openLive) }

// liveMapping is an active mapping an online rotation suspends and reloads.
type liveMapping struct {
	name, uuid string
	layout     reencryptlive.Layout
}

// openLive checks that name is an active mapping of the volume whose header
// UUID is headerUUID (Activate's device-mapper UUID) before a rotation
// touches it.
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
	info, err := sys.infoByName(name)
	if err != nil {
		if dmpkg.IsNoSuchDevice(err) {
			return nil, errs.At(pkgName, op, "", &errs.Error{Kind: ErrNotActive,
				Detail: fmt.Sprintf("no active mapping %q to reencrypt online", name), Err: err})
		}
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "inspect the mapping", Err: err})
	}
	uuid := mappingUUID(headerUUID, name)
	if info.UUID != uuid {
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: fmt.Sprintf("the mapping %q is not this volume's: its device-mapper UUID is %q", name, info.UUID)})
	}
	if err := checkLiveDevice(name, l); err != nil {
		return nil, errs.At(pkgName, op, "", err)
	}
	return &liveMapping{name: name, uuid: uuid, layout: l}, nil
}

// checkLiveDevice refuses a mapping whose live table is not, in every
// target, a mapping of the device being re-encrypted: a mapping carrying
// this volume's UUID over another device (a stale table, a copy of the
// volume) must not be suspended and reloaded onto this one.
func checkLiveDevice(name string, l reencryptlive.Layout) error {
	devices, err := sys.tableDevices(name)
	if err != nil {
		return &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "read the mapping's live table", Err: err}
	}
	want := fmt.Sprintf("%d:%d", l.Major, l.Minor)
	if len(devices) == 0 {
		return &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: fmt.Sprintf("the mapping %q has an empty live table, not a mapping of device %s", name, want)}
	}
	for _, d := range devices {
		if d != want {
			return &errs.Error{Kind: errs.ErrInvalidArgument,
				Detail: fmt.Sprintf("the mapping %q maps device %s, not device %s being re-encrypted", name, d, want)}
		}
	}
	return nil
}

// Suspend suspends the mapping; the kernel flushes the I/O in flight first.
func (m *liveMapping) Suspend(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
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
