package dmcrypt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	devmapper "github.com/anatol/devmapper.go"
	"golang.org/x/sys/unix"

	dmpkg "github.com/jeremyhahn/go-luks2/internal/dm"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/integrity"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// subdeviceUUIDPrefix marks a device-mapper device that exists only under
// another mapping, as cryptsetup marks the dm-integrity device of an
// authenticated segment; closing the mapping removes it.
const subdeviceUUIDPrefix = "CRYPT-SUBDEV-"

// subdeviceUUID is the UUID cryptsetup gives an authenticated segment's
// dm-integrity device, so either tool closes what the other opened.
func subdeviceUUID(headerUUID, name string) string {
	uuid := subdeviceUUIDPrefix + strings.ReplaceAll(headerUUID, "-", "") + "-" + name
	if len(uuid) > dmUUIDMaxLength {
		uuid = uuid[:dmUUIDMaxLength]
	}
	return uuid
}

// activateAuthenticated maps an authenticated segment: the dm-integrity
// device <name>_dif over the backing device, then the dm-crypt target over
// it. A failure removes what this call created, the crypt target first.
func activateAuthenticated(ctx context.Context, name, headerUUID string, target *luks2.Target, key *luks2.Key) (*Mapping, error) {
	const op = "Activate"
	if target.Integrity.Unformatted {
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: "the dm-integrity layer of the authenticated segment is not initialized; run FormatIntegrity first"})
	}
	subName := name + integrity.SubdeviceSuffix
	if err := ValidateName(subName); err != nil {
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: fmt.Sprintf("an authenticated segment also maps %q, so the name must leave room for the %q suffix", subName, integrity.SubdeviceSuffix), Err: err})
	}
	if _, err := sys.infoByName(subName); err == nil {
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: ErrActive,
			Detail: fmt.Sprintf("the device-mapper name %q, the dm-integrity device under %q, is already in use", subName, name)})
	} else if !dmpkg.IsNoSuchDevice(err) {
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "inspect the device-mapper target of " + subName, Err: err})
	}

	subUUID := subdeviceUUID(headerUUID, subName)
	table := devmapper.IntegrityTable{
		Length:   target.Length,
		Device:   fmt.Sprintf("%d:%d", target.Major, target.Minor),
		Offset:   target.Offset,
		TagSize:  uint64(target.Integrity.TagSize),
		Mode:     "J",
		Features: target.Integrity.Features,
	}
	subDevNo, created, err := activateSubdevice(ctx, subName, subUUID, table)
	if err != nil {
		if created {
			err = errors.Join(err, rollback(context.WithoutCancel(ctx), subName, subUUID, subDevNo))
		}
		return nil, errs.At(pkgName, op, "", err)
	}

	// The crypt target maps the whole dm-integrity device from its start.
	crypt := *target
	crypt.Major, crypt.Minor = unix.Major(subDevNo), unix.Minor(subDevNo)
	crypt.Offset = 0
	m, err := activateTarget(ctx, name, mappingUUID(headerUUID, name), &crypt, key)
	if err != nil {
		return nil, errors.Join(err, rollback(context.WithoutCancel(ctx), subName, subUUID, subDevNo))
	}
	return m, nil
}

// activateSubdevice creates and loads a device that carries no key.
func activateSubdevice(ctx context.Context, name, uuid string, table devmapper.Table) (devNo uint64, created bool, err error) {
	devNo, err = sys.create(ctx, name, uuid)
	if err != nil {
		if errors.Is(err, unix.EBUSY) {
			return 0, false, &errs.Error{Kind: ErrActive,
				Detail: fmt.Sprintf("the device-mapper name %q was taken by another activation (%v)", name, err)}
		}
		return 0, false, &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "failed to create the dm-integrity device", Err: err}
	}
	if err := activateCreated(name, uuid, devNo, table); err != nil {
		return devNo, true, &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "failed to load the dm-integrity device", Err: err}
	}
	return devNo, true, nil
}

// removeSubdevice removes the dm-integrity device under a mapping that has
// been removed: <name>_dif, when its UUID marks it a subdevice. No such
// device, or one that is not a subdevice, is left alone.
func removeSubdevice(ctx context.Context, name string) error {
	subName := name + integrity.SubdeviceSuffix
	if ValidateName(subName) != nil {
		return nil
	}
	gone := false
	attempts, err := retryWhileBusy(ctx, func() error {
		info, err := sys.infoByName(subName)
		if err != nil {
			if dmpkg.IsNoSuchDevice(err) {
				gone = true
				return nil
			}
			return err
		}
		if !strings.HasPrefix(info.UUID, subdeviceUUIDPrefix) {
			gone = true
			return nil
		}
		return sys.remove(subName)
	})
	if gone || err == nil {
		return nil
	}
	if errors.Is(err, unix.EBUSY) {
		return &errs.Error{Kind: ErrBusy, Detail: fmt.Sprintf(
			"the dm-integrity device %q under %q was still held after %d attempts over %v; remove it with `dmsetup remove %s`",
			subName, name, attempts, dmpkg.RemoveRetryBudget, subName), Err: err}
	}
	return &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "failed to remove the dm-integrity device " + subName, Err: err}
}

// formatLength is the length of the dm-integrity table that formats the
// layer, in bytes: cryptsetup loads 8 sectors, enough for the kernel to
// write the superblock and journal over the whole backing area.
const formatLength = 8 * 512

// FormatIntegrityOptions tune FormatIntegrity. The zero value wipes, as
// cryptsetup luksFormat --integrity does by default.
type FormatIntegrityOptions struct {
	// NoWipe skips writing zeros through the mapping, as cryptsetup's
	// --integrity-no-wipe: a sector then fails to read until it is written.
	NoWipe bool
}

// FormatIntegrity initializes the dm-integrity layer of a volume formatted
// with luks2.FormatParams.Integrity, as cryptsetup luksFormat --integrity
// does once its header is written. The kernel formats the zeroed superblock
// at the segment offset when a dm-integrity table is first loaded over it;
// FormatIntegrity loads one under name+"_dif" and removes it again. It then
// activates the volume under name, writes zeros across the whole mapping so
// every sector carries a valid tag -- until a sector is written, reading it
// fails -- and deactivates it; opts.NoWipe leaves the tags unwritten, as
// cryptsetup's --integrity-no-wipe. A layer that is already initialized is
// not formatted again: only the wipe runs.
func FormatIntegrity(ctx context.Context, v *luks2.Volume, key *luks2.Key, name string, opts FormatIntegrityOptions) error {
	const op = "FormatIntegrity"
	if err := ctxErr(ctx); err != nil {
		return errs.At(pkgName, op, "", err)
	}
	if err := ValidateName(name); err != nil {
		return errs.At(pkgName, op, "", err)
	}
	if v == nil || key == nil {
		return errs.At(pkgName, op, "", &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "volume and key are required"})
	}
	hdr, err := v.Header(ctx)
	if err != nil {
		return errs.At(pkgName, op, "", err)
	}
	target, err := v.Target(ctx, key)
	if err != nil {
		return errs.At(pkgName, op, "", err)
	}
	if target.Integrity == nil {
		return errs.At(pkgName, op, "", &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: "the volume's segment is not authenticated; there is no dm-integrity layer to format"})
	}
	if target.Integrity.Unformatted {
		if err := formatSubdevice(ctx, name, hdr.UUID(), target); err != nil {
			return errs.At(pkgName, op, "", err)
		}
	}
	if opts.NoWipe {
		return nil
	}
	m, err := Activate(ctx, v, key, name)
	if err != nil {
		return errs.At(pkgName, op, "", err)
	}
	werr := sys.zeroDevice(ctx, m.Path())
	if werr != nil {
		werr = &errs.Error{Kind: errs.KindOf(werr, errs.ErrIO), Detail: "wipe the authenticated mapping " + name, Err: werr}
	}
	if err := errors.Join(werr, Deactivate(context.WithoutCancel(ctx), name)); err != nil {
		return errs.At(pkgName, op, "", err)
	}
	return nil
}

// formatSubdevice has the kernel format the dm-integrity layer: it loads
// the format table under name+"_dif" and removes it.
func formatSubdevice(ctx context.Context, name, headerUUID string, target *luks2.Target) error {
	subName := name + integrity.SubdeviceSuffix
	if err := ValidateName(subName); err != nil {
		return &errs.Error{Kind: errs.ErrInvalidArgument,
			Detail: fmt.Sprintf("an authenticated segment also maps %q, so the name must leave room for the %q suffix", subName, integrity.SubdeviceSuffix), Err: err}
	}
	subUUID := subdeviceUUID(headerUUID, subName)
	table := devmapper.IntegrityTable{
		Length:   formatLength,
		Device:   fmt.Sprintf("%d:%d", target.Major, target.Minor),
		Offset:   target.Offset,
		TagSize:  uint64(target.Integrity.TagSize),
		Mode:     "J",
		Features: target.Integrity.Features,
	}
	devNo, created, err := activateSubdevice(ctx, subName, subUUID, table)
	if err != nil {
		if created {
			err = errors.Join(err, rollback(context.WithoutCancel(ctx), subName, subUUID, devNo))
		}
		return err
	}
	return removeSubdevice(context.WithoutCancel(ctx), name)
}

// zeroDevice writes zeros over the whole block device at path and syncs it.
func zeroDevice(ctx context.Context, path string) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	zeros := make([]byte, 1<<20)
	for done := int64(0); done < size; {
		if err := ctxErr(ctx); err != nil {
			return err
		}
		n, err := f.Write(zeros[:min(int64(len(zeros)), size-done)])
		if err != nil {
			return err
		}
		done += int64(n)
	}
	return f.Sync()
}
