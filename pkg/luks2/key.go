// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"context"
	"fmt"
	"strconv"

	"github.com/jeremyhahn/go-enclave"

	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/internal/device"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/internal/reencryptlive"
	"github.com/jeremyhahn/go-luks2/internal/secret"
	"github.com/jeremyhahn/go-luks2/internal/volkey"
)

// decodeDevNo splits a device-mapper device number into its major and
// minor, the exact inverse of the unix.Mkdev that creates nodes.
func decodeDevNo(devNo uint64) (major, minor uint32) {
	return unix.Major(devNo), unix.Minor(devNo)
}

// Key is a LUKS2 volume key: a capability obtained only by unlocking, bound
// to the volume and the keyslot it was recovered from. Its bytes are not
// exported; volkey.Borrow, reachable only inside this module, is the only
// route to them, so a consumer cannot extract the key through this type.
type Key = volkey.Key

// Target is the dm-crypt activation parameters for an unlocked key. It
// carries no secret -- key is consulted only through Size(), never its
// bytes -- and that is the whole reason it is a plain, loggable struct.
type Target struct {
	Major, Minor   uint32
	Offset, Length uint64
	Cipher         string
	KeySize        int
	IVOffset       uint64
	SectorSize     int
	Flags          []string
	// Integrity is set when the segment is authenticated by dm-integrity
	// (cryptsetup --integrity): the mapping is then a dm-integrity device
	// over Offset..Offset+Length with a dm-crypt device on top of it.
	// Nil for a plain dm-crypt segment.
	Integrity *TargetIntegrity
}

// TargetIntegrity carries the dm-integrity parameters of an authenticated
// segment, as cryptsetup loads them.
type TargetIntegrity struct {
	// TagBytes is the per-sector tag dm-integrity stores.
	TagBytes int
	// Cipher is the dm-crypt cipher string over the integrity device, e.g.
	// "capi:authenc(hmac(sha256),xts(aes))-plain64"; it replaces
	// Target.Cipher in the dm-crypt table.
	Cipher string
	// Arg is the dm-crypt optional argument naming the tag, e.g.
	// "integrity:32:aead".
	Arg string
}

// unlockHeader takes the shared lock, reads the primary header, checks requirements and selects the crypt segment; the caller unlocks the result.
func (v *Volume) unlockHeader(ctx context.Context, op string) (*device.Locked, string, *header.Metadata, error) {
	locked, err := v.lockFor(ctx, device.LockShared)
	if err != nil {
		return nil, "", nil, errAt(op, v.path, err)
	}

	// The current copy, not the primary alone: a torn primary must not refuse
	// a volume cryptsetup opens from the secondary (readCurrentHeader).
	cur, err := readCurrentHeader(locked.File())
	if err != nil {
		_ = locked.Unlock()
		return nil, "", nil, errAt(op, v.path, err)
	}
	metadata := cur.Metadata

	// A container mid an operation this package does not implement (an
	// interrupted cryptsetup reencrypt is the case that matters) must be
	// refused for activation, the same as for a write.
	if err := metadata.CheckRequirementsImplemented(); err != nil {
		_ = locked.Unlock()
		detail, _ := unsupportedRequirementDetail(err)
		// cryptsetup resumes a run that stopped inside its hot zone only after a repair.
		finish := "cryptsetup reencrypt --resume-only (first cryptsetup repair <device> if the run stopped inside its hot zone)"
		if resumableReencryption(metadata, v.sys) {
			finish = "(*Volume).ResumeReencrypt, or " + finish
		}
		return nil, "", nil, errAt(op, v.path, &errs.Error{Kind: ErrUnsupportedRequirement, Err: err,
			Detail: "activate the volume: " + detail + "; finish the operation with the tool that set the requirement; for an interrupted reencryption: " + finish})
	}

	segmentID, _, err := activationSegmentWithFIPS(metadata, v.sys.fipsMode)
	if err != nil {
		_ = locked.Unlock()
		return nil, "", nil, errAt(op, v.path, err)
	}

	return locked, segmentID, metadata, nil
}

// resumableReencryption reports whether the header records an interrupted
// reencryption ResumeReencrypt accepts, as far as the header alone tells: the
// credentials and the data are checked by the resume itself. A checksum run
// stopped inside a hot zone is not reported, because ResumeReencrypt refuses
// it when the data shows the zone written in part.
func resumableReencryption(m *header.Metadata, sys volumeSys) bool {
	state, in, err := m.ReencryptState()
	if err != nil || !in || m.CheckRequirementsImplementedInReencryption() != nil {
		return false
	}
	cipher := segmentEncryption(m, state.BackupFinal)
	if checkReencryptSupported(state.Keyslot, cipher) != nil || reencryptFIPSCipher(sys.fipsMode(), cipher) != nil {
		return false
	}
	from, err := reencryptSideOf(m, state.BackupPrevious, sys)
	if err != nil {
		return false
	}
	to, err := reencryptSideOf(m, state.BackupFinal, sys)
	if err != nil || from.offset != to.offset {
		return false
	}
	if state.Version < 2 || state.VerificationDigest == "" {
		return false
	}
	return state.Keyslot.Resilience != header.ReencryptResilienceChecksum || len(state.InReencryption) == 0
}

// Unlock recovers the volume key by trying the keyslots bound to the volume's
// data segment against pass: every PriorityPrefer keyslot, then every
// PriorityNormal one, each in ascending id order. A PriorityIgnore keyslot is
// not tried; UnlockKeyslot opens it by name. pass is the caller's enclave and
// stays the caller's: it is only ever borrowed.
func (v *Volume) Unlock(ctx context.Context, pass enclave.ByteAccess) (*Key, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if err := v.checkOpen("Volume.Unlock"); err != nil {
		return nil, err
	}

	const op = "Volume.Unlock"
	locked, _, metadata, err := v.unlockHeader(ctx, op)
	if err != nil {
		return nil, err
	}
	defer func() { _ = locked.Unlock() }()

	var masterKey enclave.ByteAccess
	var slotID string
	err = secret.Borrow(op, pass, func(b []byte) error {
		var derr error
		masterKey, slotID, derr = getVolumeKey(ctx, locked.File(), v.path, b, metadata, v.sys)
		return derr
	})
	if err != nil {
		return nil, errAt(op, v.path, err)
	}

	slot, _ := strconv.Atoi(slotID) // slotID always came from header.CanonicalKeyslotID
	return volkey.New(masterKey, slot), nil
}

// UnlockKeyslot recovers the volume key from exactly keyslot, whatever its
// priority, refusing with ErrKeyslotNotFound if it does not exist or is not
// bound to the volume's data segment -- trying it anyway would risk
// recovering a key this volume's data segment was never encrypted with.
func (v *Volume) UnlockKeyslot(ctx context.Context, keyslot int, pass enclave.ByteAccess) (*Key, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if err := v.checkOpen("Volume.UnlockKeyslot"); err != nil {
		return nil, err
	}

	const op = "Volume.UnlockKeyslot"
	locked, _, metadata, err := v.unlockHeader(ctx, op)
	if err != nil {
		return nil, err
	}
	defer func() { _ = locked.Unlock() }()

	id := strconv.Itoa(keyslot)
	if !keyslotBoundToDataSegments(metadata, id) {
		return nil, errAt(op, v.path, &errs.Error{Kind: ErrKeyslotNotFound,
			Detail: fmt.Sprintf("keyslot %d does not exist or is not bound to the volume's data segment", keyslot)})
	}

	var masterKey enclave.ByteAccess
	err = secret.Borrow(op, pass, func(b []byte) error {
		var derr error
		masterKey, _, derr = getMasterKeySlot(ctx, locked.File(), v.path, b, metadata, []string{id}, v.sys)
		return derr
	})
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	return volkey.New(masterKey, keyslot), nil
}

// UnlockWithVolumeKey verifies vk against the volume's digests and returns
// it as a Key bound to no keyslot (header.Keyslot() reports -1). vk is the
// caller's enclave and stays the caller's: the returned Key holds its own
// copy.
func (v *Volume) UnlockWithVolumeKey(ctx context.Context, vk enclave.ByteAccess) (*Key, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if err := v.checkOpen("Volume.UnlockWithVolumeKey"); err != nil {
		return nil, err
	}

	const op = "Volume.UnlockWithVolumeKey"
	if err := validateVolumeKey(vk); err != nil {
		return nil, errAt(op, v.path, err)
	}

	locked, segmentID, metadata, err := v.unlockHeader(ctx, op)
	if err != nil {
		return nil, err
	}
	defer func() { _ = locked.Unlock() }()

	if err := verifyVolumeKeyForSegment(ctx, vk, segmentID, metadata); err != nil {
		return nil, errAt(op, v.path, &errs.Error{Kind: errs.KindOf(err, ErrWrongKey), Detail: "open the volume with the supplied volume key", Err: err})
	}

	var cloned enclave.ByteAccess
	err = secret.Borrow(op, vk, func(b []byte) error {
		var cerr error
		cloned, cerr = v.sys.custody.Clone(op, b)
		return cerr
	})
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	return volkey.New(cloned, -1), nil
}

// Target computes the dm-crypt activation parameters for the volume's
// current header, re-reading it under the shared lock, and verifies key
// against that header's digest for the segment it maps.
//
// key was verified when it was unlocked, against the header as it was then.
// The header can have been rewritten since, by this process or another, and
// a table built from the new header must not be handed a key that does not
// open it: a key the re-read header does not verify is refused with
// ErrWrongKey, as is a key unlocked from a different volume. Beyond that
// check, key is consulted only for its size.
func (v *Volume) Target(ctx context.Context, key *Key) (*Target, error) {
	if install := reencryptlive.InstallFrom[Target](ctx); install != nil {
		var got *Target
		err := v.withTarget(ctx, key, func(headerUUID string, t *Target) error {
			got = t
			return install(headerUUID, t)
		})
		if err != nil {
			return nil, err
		}
		return got, nil
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if err := v.checkOpen("Volume.Target"); err != nil {
		return nil, err
	}
	return v.target(ctx, key)
}

// target is Target's body; the caller holds mu.
func (v *Volume) target(ctx context.Context, key *Key) (*Target, error) {
	const op = "Volume.Target"
	locked, segmentID, metadata, err := v.unlockHeader(ctx, op)
	if err != nil {
		return nil, err
	}
	defer func() { _ = locked.Unlock() }()

	if err := volkey.Verify(key, func(vk enclave.ByteAccess) error {
		return verifyVolumeKeyForSegment(ctx, vk, segmentID, metadata)
	}); err != nil {
		return nil, errAt(op, v.path, &errs.Error{Kind: errs.KindOf(err, ErrWrongKey),
			Detail: "verify the key against the volume's current header (a header rewritten since the key was unlocked, or another volume's key, does not verify)", Err: err})
	}

	f := locked.File()
	segment := metadata.Segments[segmentID]

	targetIntegrity, err := segmentTargetIntegrity(segment, key.Size(), v.sys.fipsMode())
	if err != nil {
		return nil, errAt(op, v.path, err)
	}

	params, err := header.CryptTableParams(metadata, segmentID, segment)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}

	offsetBytes, err := parseSize(segment.Offset)
	if err != nil {
		return nil, errAt(op, v.path, &errs.Error{Kind: errs.KindOf(err, errs.ErrInvalidHeader), Detail: "invalid segment offset", Err: err})
	}

	var sizeBytes int64
	if segment.Size == "dynamic" {
		devSize, err := deviceSizeFromFile(f)
		if err != nil {
			return nil, errAt(op, v.path, &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "failed to get device size", Err: err})
		}
		sizeBytes = devSize - offsetBytes
	} else {
		sizeBytes, err = parseSize(segment.Size)
		if err != nil {
			return nil, errAt(op, v.path, &errs.Error{Kind: errs.KindOf(err, errs.ErrInvalidHeader), Detail: "invalid segment size", Err: err})
		}
	}

	length, err := safeInt64ToUint64(sizeBytes)
	if err != nil {
		return nil, errAt(op, v.path, &errs.Error{Kind: errs.KindOf(err, errs.ErrInvalidHeader), Detail: "invalid segment size", Err: err})
	}
	backendOffset, err := safeInt64ToUint64(offsetBytes)
	if err != nil {
		return nil, errAt(op, v.path, &errs.Error{Kind: errs.KindOf(err, errs.ErrInvalidHeader), Detail: "invalid segment offset", Err: err})
	}

	backingDevNo, err := v.sys.blockDeviceOf(f)
	if err != nil {
		return nil, errAt(op, v.path, &errs.Error{Kind: errs.KindOf(err, ErrInvalidArgument), Detail: "identify the device to map " + v.path, Err: err})
	}
	major, minor := decodeDevNo(backingDevNo)

	sectorSize, err := safeUint64ToInt(params.SectorSize)
	if err != nil {
		return nil, errAt(op, v.path, &errs.Error{Kind: errs.KindOf(err, errs.ErrInvalidHeader), Detail: "invalid segment sector size", Err: err})
	}

	return &Target{
		Major:      major,
		Minor:      minor,
		Offset:     backendOffset,
		Length:     length,
		Cipher:     params.Encryption,
		KeySize:    key.Size() * 8,
		IVOffset:   params.IVTweak,
		SectorSize: sectorSize,
		Flags:      params.Flags,
		Integrity:  targetIntegrity,
	}, nil
}
