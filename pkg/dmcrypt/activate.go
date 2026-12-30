// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

// Package dmcrypt is activation: the kernel keyring plus device-mapper
// (root). It is the only way to keep pkg/luks2 rootless and exec-free.
//
// Activate reads the volume's target and installs its table under the
// volume's shared lock, so a rotation, which holds that lock exclusively,
// never misses the new mapping.
// Reading the target re-reads the header, re-verifies the key against it -- a key the
// re-read header does not verify is refused with luks2.ErrWrongKey -- and
// re-derives the dm-crypt table parameters; it then maps the pinned descriptor's major:minor, never a
// path. The mapping is a transaction from the moment its create ioctl
// succeeds: every failure after that point rolls the target back, under a
// cancellation-proof context and its own clock budget, so a canceled
// caller does not leave a plaintext device behind. A rollback that cannot
// confirm the removal is reported as ErrStillLive.
//
// Importing this package also registers the step (*luks2.Volume).Format needs
// for an authenticated segment (luks2.FormatParams.Integrity): it writes the
// dm-integrity superblock and zeroes the data area, and needs root. Without
// the import that format is refused with luks2.ErrUnsupported.
package dmcrypt

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/anatol/devmapper.go"
	"golang.org/x/sys/unix"

	dmpkg "github.com/jeremyhahn/go-luks2/internal/dm"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	keyringpkg "github.com/jeremyhahn/go-luks2/internal/keyring"
	"github.com/jeremyhahn/go-luks2/internal/volkey"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// dmUUIDMaxLength is the longest dm UUID the kernel stores: DM_UUID_LEN
// (129) less its terminating NUL.
const dmUUIDMaxLength = 128

// mappingUUIDPrefix starts the dm UUID of every LUKS2 crypt mapping, as
// cryptsetup writes it.
const mappingUUIDPrefix = "CRYPT-LUKS2-"

// dmUUID is <prefix><header uuid without dashes>-<name>, cut to what the
// kernel stores.
func dmUUID(prefix, headerUUID, name string) string {
	uuid := prefix + strings.ReplaceAll(headerUUID, "-", "") + "-" + name
	if len(uuid) > dmUUIDMaxLength {
		uuid = uuid[:dmUUIDMaxLength]
	}
	return uuid
}

// mappingUUID is cryptsetup's dm UUID for mapping name of headerUUID, cut to what the kernel stores.
func mappingUUID(headerUUID, name string) string {
	return dmUUID(mappingUUIDPrefix, headerUUID, name)
}

// Activate maps v's data segment as name with key, passing the key to dm-crypt
// as a kernel-keyring reference. It needs root, and v must be on a block
// device: attach an image file to a loop device first.
//
// A segment with integrity is mapped as two devices, name over <name>_dif, so
// its name can have at most MaxNameLength-4 bytes.
//
// v and key stay the caller's to close and destroy, on success and on failure.
// The mapping needs neither once Activate has returned. It lives until
// Deactivate or a reboot.
//
// Activate holds the volume's shared lock from reading the target until it
// returns, so also while it waits for udev to make the /dev node. A call that
// needs the lock exclusively waits until then.
//
// Errors to handle, with errors.Is:
//
//   - ErrInvalidName, or luks2.ErrInvalidArgument for a nil v or key;
//   - ErrActive: the name is in use. The mapping that holds it is untouched;
//   - luks2.ErrWrongKey: the header as it is now does not verify key;
//   - ErrPermissionDenied: the process may not use device-mapper;
//   - ErrKeyringUnavailable: the keyring cannot hold the key. errors.As
//     finds a *KeyringError, and there is no fallback that puts the key in the table;
//   - ErrKeyringEntryExists and ErrKeyringKeyNotReleased: a keyring entry was
//     there before, or could not be removed after;
//   - ErrDeviceChanged and ErrNodeUnverified: the target or its /dev node is
//     not the one this call created;
//   - ErrStillLive: the call failed and a mapping it created may still exist.
//     The message names the command or the call that checks for it or closes it.
//
// Errors from reading the header pass through from pkg/luks2. After the target
// is created, a failure can be a join of the cause and the rollback's error.
func Activate(ctx context.Context, v *luks2.Volume, key *luks2.Key, name string) (*Mapping, error) {
	const op = "Activate"
	if err := ctxErr(ctx); err != nil {
		return nil, errs.At(pkgName, op, "", err)
	}
	if err := ValidateName(name); err != nil {
		return nil, errs.At(pkgName, op, "", err)
	}
	// Before any device-mapper or keyring call, so a missing argument is the
	// same typed refusal whatever privilege the caller runs with.
	if v == nil {
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "volume is required"})
	}
	if key == nil {
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "key is required"})
	}

	// An early, cheap refusal; the create ioctl is what keeps two activations apart.
	if _, err := sys.infoByName(name); err == nil {
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: ErrActive,
			Detail: fmt.Sprintf("the device-mapper name %q is already in use", name)})
	} else if !dmpkg.IsNoSuchDevice(err) {
		return nil, errs.At(pkgName, op, "", &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "inspect the device-mapper target of " + name, Err: err})
	}

	// The target is read and the table installed under the volume's shared
	// device lock, which an online rotation holds exclusively: a rotation
	// either sees this mapping as a second holder and refuses, or has ended
	// before the target is read.
	var m *Mapping
	var installErr error
	err := sys.withTarget(ctx, v, key, func(headerUUID string, target *luks2.Target) error {
		m, installErr = installTarget(ctx, v.Path(), name, headerUUID, target, key)
		return installErr
	})
	if installErr != nil {
		return nil, installErr
	}
	if err != nil {
		return nil, errs.At(pkgName, op, "", err)
	}
	return m, nil
}

// installTarget maps target as name, through a dm-integrity layer when the
// segment is authenticated.
func installTarget(ctx context.Context, path, name, headerUUID string, target *luks2.Target, key *luks2.Key) (*Mapping, error) {
	const op = "Activate"
	if target.Integrity != nil {
		sb, err := integritySuperblock(path, target)
		if err != nil {
			return nil, errs.At(pkgName, op, "", err)
		}
		return activateIntegrityTarget(ctx, name, mappingUUID(headerUUID, name), integrityUUID(headerUUID, name), target, sb, key)
	}
	return activateTarget(ctx, name, mappingUUID(headerUUID, name), target, key)
}

// integritySuffix names the dm-integrity device under an authenticated
// mapping: <name>_dif, as cryptsetup names it (lib/setup.c).
const integritySuffix = "_dif"

// integrityUUID is the dm UUID cryptsetup gives the dm-integrity device of
// a LUKS2 mapping: CRYPT-SUBDEV-<header uuid without dashes>-<name>_dif
// (dm_prepare_uuid with type CRYPT_SUBDEV), cut like mappingUUID.
func integrityUUID(headerUUID, name string) string {
	return dmUUID("CRYPT-SUBDEV-", headerUUID, name+integritySuffix)
}

// integritySuperblock reads and checks the dm-integrity superblock at the
// start of target's segment: its tag and block size must be the segment's,
// and the data it provides must fit the segment.
func integritySuperblock(path string, target *luks2.Target) (dmpkg.IntegritySuperblock, error) {
	devNo := unix.Mkdev(target.Major, target.Minor)
	if err := sys.dropCachedSuperblock(path, devNo, target.Offset); err != nil {
		return dmpkg.IntegritySuperblock{}, &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "drop the cached dm-integrity superblock of " + path, Err: err}
	}
	b, err := sys.readIntegritySuperblock(path, devNo, target.Offset)
	if err != nil {
		return dmpkg.IntegritySuperblock{}, &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "read the dm-integrity superblock of " + path, Err: err}
	}
	sb, err := dmpkg.ParseIntegritySuperblock(b, target.Length/dmSectorSize)
	if err != nil {
		return dmpkg.IntegritySuperblock{}, err
	}
	if int(sb.TagBytes) != target.Integrity.TagBytes || int(sb.BlockSize()) != target.SectorSize {
		return dmpkg.IntegritySuperblock{}, &errs.Error{Kind: errs.ErrInvalidHeader, Detail: fmt.Sprintf(
			"the dm-integrity superblock records a %d-byte tag and %d-byte blocks; the segment takes a %d-byte tag and %d-byte sectors",
			sb.TagBytes, sb.BlockSize(), target.Integrity.TagBytes, target.SectorSize)}
	}
	return sb, nil
}

// dmSectorSize is the 512-byte unit device-mapper tables count in.
const dmSectorSize = 512

// activateIntegrityTarget activates an authenticated segment the way
// cryptsetup stacks it: <name>_dif, a dm-integrity device over the segment
// exposing the superblock's provided_data_sectors, then <name>, the
// dm-crypt device over <name>_dif at offset 0 with the authenticated cipher
// and its integrity argument. A failure at either step removes both.
func activateIntegrityTarget(ctx context.Context, name, uuid, difUUID string, target *luks2.Target, sb dmpkg.IntegritySuperblock, key *luks2.Key) (*Mapping, error) {
	const op = "Activate"
	difName := name + integritySuffix
	// The integrity layer's name is four bytes longer: a name that fits
	// MaxNameLength alone can still leave no room for the suffix.
	if err := ValidateName(difName); err != nil {
		return nil, errs.At(pkgName, op, "", err)
	}

	difNo, created, err := activateIntegrityLayer(ctx, difName, difUUID, target, sb)
	if err != nil {
		if !created {
			return nil, errs.At(pkgName, op, "", err)
		}
		return nil, errs.At(pkgName, op, "", errors.Join(err, rollback(context.WithoutCancel(ctx), difName, difUUID, difNo)))
	}

	top := *target
	top.Major, top.Minor = unix.Major(difNo), unix.Minor(difNo)
	top.Offset = 0
	top.Length = sb.ProvidedDataSectors * dmSectorSize
	top.Cipher = target.Integrity.Cipher
	top.Flags = append(append([]string(nil), target.Flags...), target.Integrity.Arg)
	top.Integrity = nil

	m, err := activateTarget(ctx, name, uuid, &top, key)
	if err != nil {
		// activateTarget has already rolled back <name>; <name>_dif goes too.
		return nil, errors.Join(err, rollback(context.WithoutCancel(ctx), difName, difUUID, difNo))
	}
	return m, nil
}

// activateIntegrityLayer creates difName, loads its dm-integrity table and
// resumes it. created reports whether the device exists for rollback.
func activateIntegrityLayer(ctx context.Context, difName, difUUID string, target *luks2.Target, sb dmpkg.IntegritySuperblock) (devNo uint64, created bool, err error) {
	devNo, err = sys.create(ctx, difName, difUUID)
	if err != nil {
		if errors.Is(err, unix.EBUSY) {
			return 0, false, &errs.Error{Kind: ErrActive,
				Detail: fmt.Sprintf("the device-mapper name %q was taken by another activation (%v)", difName, err)}
		}
		return 0, false, &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "failed to create the dm-integrity device", Err: err}
	}
	table := dmpkg.IntegrityTable{
		Length:        sb.ProvidedDataSectors,
		BackendDevice: fmt.Sprintf("%d:%d", target.Major, target.Minor),
		BackendOffset: target.Offset / dmSectorSize,
		TagBytes:      target.Integrity.TagBytes,
		BlockSize:     target.SectorSize,
		AllowDiscards: slices.Contains(target.Flags, "allow_discards"),
		FixPadding:    sb.Flags&dmpkg.IntegrityFlagFixedPadding != 0,
		FixHMAC:       sb.Flags&dmpkg.IntegrityFlagFixedHMAC != 0,
	}
	if err := confirmCreated(difName, difUUID, devNo); err != nil {
		return devNo, true, err
	}
	if err := sys.loadIntegrity(difName, table); err != nil {
		return devNo, true, &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "failed to load the dm-integrity table", Err: err}
	}
	if err := confirmCreated(difName, difUUID, devNo); err != nil {
		return devNo, true, err
	}
	if err := sys.resume(difName); err != nil {
		return devNo, true, &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "failed to resume the dm-integrity device", Err: err}
	}
	return devNo, true, nil
}

// activateTarget creates, keys, loads, resumes and verifies the target, rolling it back uncancellably on any failure after the create.
func activateTarget(ctx context.Context, name, uuid string, target *luks2.Target, key *luks2.Key) (*Mapping, error) {
	const op = "Activate"
	backend := fmt.Sprintf("%d:%d", target.Major, target.Minor)

	devNo, created, err := activateTable(ctx, name, uuid, backend, target, key)
	if err != nil {
		if !created {
			return nil, errs.At(pkgName, op, "", err)
		}
		return nil, errs.At(pkgName, op, "", errors.Join(err, rollback(context.WithoutCancel(ctx), name, uuid, devNo)))
	}

	info := &devmapper.DeviceInfo{Name: name, UUID: uuid, DevNo: devNo}

	// Ensure /dev/dm-N names this device; non-fatal, but reported with any readiness failure.
	nodeErr := sys.ensureNode(ctx, name, info)

	// Wait until /dev/mapper/<name> is verifiably this device.
	if err := sys.waitReady(ctx, name, info); err != nil {
		readiness := &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "device not ready after activation", Err: err}
		if nodeErr != nil {
			readiness.Detail = fmt.Sprintf("%s (creating the device node also failed: %v)", readiness.Detail, nodeErr)
		}
		return nil, errs.At(pkgName, op, "", errors.Join(readiness, rollback(context.WithoutCancel(ctx), name, uuid, devNo)))
	}

	major, minor := unix.Major(devNo), unix.Minor(devNo)
	return &Mapping{Name: name, UUID: uuid, Major: major, Minor: minor}, nil
}

// activateTable runs the whole activation on a discarded thread and reports the target's device number and whether it created one.
func activateTable(ctx context.Context, name, uuid, backend string, target *luks2.Target, key *luks2.Key) (devNo uint64, created bool, err error) {
	err = keyringpkg.RunOnDiscardedThread(func() error {
		var createErr error
		devNo, createErr = sys.create(ctx, name, uuid)
		if createErr != nil {
			if errors.Is(createErr, unix.EBUSY) {
				// The kernel's answer for a name or UUID already in use:
				// another activation got there first, and its mapping is
				// its own.
				return &errs.Error{Kind: ErrActive,
					Detail: fmt.Sprintf("the device-mapper name %q was taken by another activation (%v)", name, createErr)}
			}
			return &errs.Error{Kind: dmKind(createErr, errs.ErrIO), Detail: "failed to create device-mapper", Err: createErr}
		}
		created = true

		// Checked before the conversion, so a hand-built Target cannot carry a negative sector size.
		if target.SectorSize < 0 {
			return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "invalid segment sector size", Err: ErrIntegerOverflow}
		}
		if target.SectorSize == 0 {
			return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "invalid segment sector size 0"}
		}
		sectorSize := uint64(target.SectorSize)

		var loadErr, releaseErr error
		borrowErr := volkey.Borrow("Activate", key, func(b []byte) error {
			// devmapper takes Length and BackendOffset in bytes.
			table := devmapper.CryptTable{
				Start:         0,
				Length:        target.Length - target.Length%sectorSize, // rounded down: dm-crypt refuses a length that is not a sector multiple
				BackendDevice: backend,
				BackendOffset: target.Offset,
				Encryption:    target.Cipher,
				IVTweak:       target.IVOffset,
				SectorSize:    sectorSize,
				Flags:         target.Flags,
			}

			// Key is never set: KeyID is used, so the hex encoding is unreachable.
			keyEntry, keyringErr := keyringpkg.AddVolumeKey(ctx, sys.keyring, uuid, b)
			if keyringErr != nil {
				return classifyKeyringErr(keyringErr)
			}

			// Released before this closure returns, on every path
			// including a panic, so the entry cannot outlive the
			// activation.
			defer func() { releaseErr = classifyKeyringErr(keyEntry.Release(sys.keyring)) }()
			table.KeyID = keyEntry.TableKeyID()

			loadErr = activateCreated(name, uuid, devNo, table)
			return loadErr
		})

		// A keyring entry left holding the key fails the activation, which then rolls back.
		if borrowErr == nil {
			return releaseErr
		}
		if loadErr != nil {
			return errors.Join(&errs.Error{Kind: dmKind(loadErr, errs.ErrIO), Detail: "failed to create device-mapper", Err: loadErr}, releaseErr)
		}
		return errors.Join(borrowErr, releaseErr)
	})
	return devNo, created, err
}

// activateCreated loads and resumes the target this call created, confirming before each step that the name still names it.
func activateCreated(name, uuid string, devNo uint64, table devmapper.Table) error {
	if err := confirmCreated(name, uuid, devNo); err != nil {
		return err
	}
	if err := sys.load(name, table); err != nil {
		return err
	}
	if err := confirmCreated(name, uuid, devNo); err != nil {
		return err
	}
	return sys.resume(name)
}

// confirmCreated reports an error unless name is still the target this
// call created: the same UUID and the device number the create returned.
func confirmCreated(name, uuid string, devNo uint64) error {
	current, err := sys.infoByName(name)
	if err != nil {
		return &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "confirm the identity of the target created for " + name, Err: err}
	}
	if current.UUID != uuid || current.DevNo != devNo {
		return &errs.Error{Kind: ErrDeviceChanged, Detail: "the device-mapper target this activate created was replaced before it was activated"}
	}
	return nil
}

// rollback removes only the target this Activate created, matched by dm UUID and device number; ctx is never cancellable.
func rollback(ctx context.Context, name, uuid string, devNo uint64) error {
	var (
		info        *devmapper.DeviceInfo
		inspectErr  error
		nothingToDo bool
	)

	attempts, err := retryWhileBusy(ctx, func() error {
		current, err := sys.infoByName(name)
		inspectErr = nil
		if err != nil {
			if dmpkg.IsNoSuchDevice(err) {
				nothingToDo = true
				return nil
			}
			inspectErr = err
			return err
		}
		if current.UUID != uuid || current.DevNo != devNo {
			nothingToDo = true
			return nil
		}
		info = current
		return sys.remove(name)
	})

	switch {
	case nothingToDo:
		return nil
	case inspectErr != nil:
		return &errs.Error{Kind: ErrStillLive, Detail: fmt.Sprintf(
			"device-mapper target %q could not be inspected after a failed activate (%v), so it cannot be confirmed removed; check for it with: dmsetup info %s",
			name, inspectErr, name)}
	case err != nil:
		return &errs.Error{Kind: ErrStillLive, Detail: fmt.Sprintf(
			"the plaintext device-mapper target %q created by this activate could not be removed after %d attempt(s) over %v (%v) and is STILL LIVE; close it with dmcrypt.Deactivate(ctx, %q)",
			name, attempts, dmpkg.RemoveRetryBudget, err, name)}
	}

	removeMappingNodes(ctx, name, info)
	return nil
}

// Deactivate removes the device-mapper target name and, for a segment with
// integrity, the <name>_dif device under it. It needs root. It does not check
// that name is a dm-crypt target: any device-mapper target of that name is
// removed.
//
// A name with no target is ErrNotActive, so a second call is not a success. A
// target something holds open is retried for 3 seconds, then left in place
// with ErrBusy; if ctx ends during that wait, the error matches ctx's. If the
// target is removed or replaced by someone else during the wait, Deactivate
// returns nil and leaves the replacement and <name>_dif alone. ErrStillLive
// means that name is gone and <name>_dif is not: remove that one with the
// dmsetup command in the message, because a second Deactivate(name) returns
// ErrNotActive.
//
// There is deliberately nothing keyring-related here: the entry holding
// the volume key is released as soon as the target has been resumed, not
// kept for the mapping's lifetime, so by the time anything can be closed
// there is nothing left to release.
func Deactivate(ctx context.Context, name string) error {
	const op = "Deactivate"
	if err := ctxErr(ctx); err != nil {
		return errs.At(pkgName, op, "", err)
	}
	if err := ValidateName(name); err != nil {
		return errs.At(pkgName, op, "", err)
	}

	// Establish identity before removing anything, retrying on EBUSY; no such device is ErrNotActive.
	var info *devmapper.DeviceInfo
	if _, err := retryWhileBusy(ctx, func() error {
		var err error
		info, err = sys.infoByName(name)
		return err
	}); err != nil {
		if dmpkg.IsNoSuchDevice(err) {
			return errs.At(pkgName, op, "", &errs.Error{Kind: ErrNotActive,
				Detail: fmt.Sprintf("no device-mapper mapping named %q exists", name)})
		}
		return errs.At(pkgName, op, "", &errs.Error{
			Kind:   dmKind(err, errs.ErrIO),
			Detail: fmt.Sprintf("cannot establish the identity of mapping %q, so it will not be removed", name),
			Err:    err})
	}

	// Retry a transient hold, re-confirming identity before every attempt.
	replaced := false
	attempts, err := retryWhileBusy(ctx, func() error {
		current, err := sys.infoByName(name)
		if err != nil {
			if dmpkg.IsNoSuchDevice(err) {
				replaced = true
				return nil
			}
			return err
		}
		if current.UUID != info.UUID || current.DevNo != info.DevNo {
			replaced = true
			return nil
		}
		return sys.remove(name)
	})
	if replaced {
		return nil
	}
	if err != nil {
		if errors.Is(err, unix.EBUSY) {
			return errs.At(pkgName, op, "", &errs.Error{
				Kind: ErrBusy,
				Detail: fmt.Sprintf(
					"%q was still held after %d attempts over %v; find the holder with `lsof /dev/mapper/%s`, `mount | grep %s` or `dmsetup info -c %s`, or schedule the removal for when it frees with `dmsetup remove --deferred %s`",
					name, attempts, dmpkg.RemoveRetryBudget, name, name, name, name),
				Err: err,
			})
		}
		return errs.At(pkgName, op, "", &errs.Error{Kind: dmKind(err, errs.ErrIO), Detail: "failed to remove device-mapper", Err: err})
	}

	// Clean up device nodes that we may have created. This is the same
	// cleanup a rolled-back Activate performs, so the two leave the same
	// state behind.
	removeMappingNodes(ctx, name, info)

	// An authenticated mapping sits on <name>_dif; it goes after the crypt
	// mapping that held it, as cryptsetup close removes it.
	if err := removeIntegrityLayer(ctx, name, info.UUID); err != nil {
		return errs.At(pkgName, op, "", err)
	}
	return nil
}

// removeIntegrityLayer removes <name>_dif when it is the dm-integrity
// device of the crypt mapping whose UUID was cryptUUID; a device of that
// name with another UUID is not ours and stays.
func removeIntegrityLayer(ctx context.Context, name, cryptUUID string) error {
	rest, ok := strings.CutPrefix(cryptUUID, mappingUUIDPrefix)
	if !ok {
		return nil
	}
	headerHex, _, _ := strings.Cut(rest, "-")
	difName, difUUID := name+integritySuffix, integrityUUID(headerHex, name)

	var info *devmapper.DeviceInfo
	notOurs := false
	attempts, err := retryWhileBusy(ctx, func() error {
		current, err := sys.infoByName(difName)
		if err != nil {
			if dmpkg.IsNoSuchDevice(err) {
				notOurs = true
				return nil
			}
			return err
		}
		if current.UUID != difUUID {
			notOurs = true
			return nil
		}
		info = current
		return sys.remove(difName)
	})
	if notOurs {
		return nil
	}
	if err != nil {
		return &errs.Error{Kind: ErrStillLive, Detail: fmt.Sprintf(
			"the dm-integrity device %q under %q could not be removed after %d attempt(s) (%v); remove it with: dmsetup remove %s",
			difName, name, attempts, err, difName), Err: err}
	}
	removeMappingNodes(ctx, difName, info)
	return nil
}
