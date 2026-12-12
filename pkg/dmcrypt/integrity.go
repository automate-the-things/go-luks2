package dmcrypt

import (
	"context"
	"errors"
	"fmt"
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
