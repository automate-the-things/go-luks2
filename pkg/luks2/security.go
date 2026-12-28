// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/jeremyhahn/go-luks2/internal/clock"
	"github.com/jeremyhahn/go-luks2/internal/device"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/internal/kdf"
)

// Security constants
const (
	MinPassphraseLength = 8
	MaxPassphraseLength = 512
	minKeySize          = 256
	maxKeySize          = 512
	minSectorSize       = 512
	maxSectorSize       = 4096
	// digestIterationTargetMs is the digest PBKDF2 calibration target, matching cryptsetup's ~100 ms at a 64-byte derivation; it guards no guessable secret.
	digestIterationTargetMs = kdf.DigestIterationTargetMs

	// digestCalibrationKeyLen is the derived length the digest calibration benchmarks: 64 bytes for every hash, as cryptsetup does.
	digestCalibrationKeyLen = kdf.DigestCalibrationKeyLen
)

// validateDevicePath validates a device path for security
func validateDevicePath(device string) error {
	if device == "" {
		return &errs.Error{Kind: ErrInvalidArgument, Detail: "device path is empty"}
	}

	// Clean resolves every ".." in an absolute path lexically.
	cleaned := filepath.Clean(device)

	// Must be absolute path
	if !filepath.IsAbs(cleaned) {
		return &errs.Error{Kind: ErrInvalidArgument, Detail: "device path is not absolute"}
	}

	// Check that device exists
	info, err := os.Stat(cleaned)
	if err != nil {
		if os.IsNotExist(err) {
			return &errs.Error{Kind: ErrDeviceNotFound, Err: err}
		}
		return &errs.Error{Kind: ErrInvalidArgument, Detail: err.Error()}
	}

	// Must be a regular file or block device
	if !isFileOrDevice(info.Mode()) {
		return &errs.Error{Kind: ErrInvalidArgument, Detail: "device path is neither a regular file nor a block device"}
	}

	return nil
}

// maxCredentialLength is the longest existing credential presented to a keyslot: cryptsetup's 8 MiB key file limit.
const maxCredentialLength = 8 << 20

// validateExistingCredential bounds a credential presented to open a keyslot: not empty and at most maxCredentialLength; the new-credential policy does not apply.
func validateExistingCredential(credential []byte) error {
	if len(credential) == 0 {
		return ErrInvalidCredential
	}
	if len(credential) > maxCredentialLength {
		return ErrInvalidCredential
	}
	return nil
}

// validatePassphraseBytes validates the length of a new passphrase this package enrolls.
func validatePassphraseBytes(passphrase []byte) error {
	if len(passphrase) < MinPassphraseLength {
		return ErrInvalidCredential
	}
	if len(passphrase) > MaxPassphraseLength {
		return ErrInvalidCredential
	}
	return nil
}

// minArgon2MemoryKB is the smallest caller-chosen Argon2 memory cost written (Format, AddKey); reading accepts header.MinArgon2Memory.
const minArgon2MemoryKB = kdf.MinArgon2MemoryKB

// validateArgon2CreateCost bounds the Argon2 costs a caller supplies, on the KDF as it resolves.
func validateArgon2CreateCost(opts formatOptionsForTest) error {
	if !isArgon2Type(resolveKDFType(normalizeKDFType(opts.KDFType), formatArgon2CostGiven(opts))) {
		return nil
	}
	// Each cost has a floor and the read side's ceiling (header.ValidateKDFCost).
	if opts.Argon2Memory != 0 && (opts.Argon2Memory < minArgon2MemoryKB || opts.Argon2Memory > header.MaxArgon2Memory) {
		return &KDFCostError{
			Param: "memory",
			Value: opts.Argon2Memory,
			Min:   minArgon2MemoryKB,
			Max:   header.MaxArgon2Memory,
		}
	}
	if opts.Argon2Time != 0 && (opts.Argon2Time < header.MinArgon2Time || opts.Argon2Time > header.MaxArgon2Time) {
		return &KDFCostError{
			Param: "time",
			Value: opts.Argon2Time,
			Min:   header.MinArgon2Time,
			Max:   header.MaxArgon2Time,
		}
	}
	// Parallelism is checked here with its siblings.
	if opts.Argon2Parallel != 0 && (opts.Argon2Parallel < header.MinArgon2Parallel || opts.Argon2Parallel > header.MaxArgon2Parallel) {
		return &KDFCostError{
			Param: "parallelism",
			Value: opts.Argon2Parallel,
			Min:   header.MinArgon2Parallel,
			Max:   header.MaxArgon2Parallel,
		}
	}
	return nil
}

// isFileOrDevice reports whether mode is one a container can live on: a regular file or a device node.
func isFileOrDevice(mode os.FileMode) bool {
	return mode.IsRegular() || mode&os.ModeDevice != 0
}

// validateKeySize accepts the volume key sizes of a plain segment, in bits: zero (the default), minKeySize or maxKeySize.
func validateKeySize(bits int) error {
	if bits != 0 && bits != minKeySize && bits != maxKeySize {
		return &errs.Error{Kind: ErrInvalidArgument,
			Detail: fmt.Sprintf("KeySize %d (must be %d or %d bits)", bits, minKeySize, maxKeySize)}
	}
	return nil
}

// validateSectorSize accepts the sector sizes Format writes, in bytes: zero (the default), minSectorSize or maxSectorSize.
func validateSectorSize(size int) error {
	if size != 0 && size != minSectorSize && size != maxSectorSize {
		return &errs.Error{Kind: ErrInvalidArgument,
			Detail: fmt.Sprintf("SectorSize %d (must be %d or %d bytes)", size, minSectorSize, maxSectorSize)}
	}
	return nil
}

// validateMetadataSize accepts what cryptsetup's --luks2-metadata-size does: zero, or a power of two from header.HeaderMinSize to header.HeaderMaxSize.
func validateMetadataSize(size int) error {
	if size == 0 {
		return nil
	}
	if !header.IsLegalHeaderSize(uint64(size)) { // #nosec G115 -- a negative size converts to one far above header.HeaderMaxSize and is refused
		return &errs.Error{Kind: ErrInvalidArgument,
			Detail: fmt.Sprintf("MetadataSize %d (must be a power of two from %d to %d bytes)", size, header.HeaderMinSize, header.HeaderMaxSize)}
	}
	return nil
}

// openDevice opens a device through sys.openFile (internal/device.Open), classifying failures such as ErrPermissionDenied.
func openDevice(op, path string, flag int, sys volumeSys) (*os.File, error) {
	return device.Open(context.Background(), op, path, flag, sys.openFile)
}

// deviceLock wraps internal/device's Pinned/Locked pair: the node flock, then cryptsetup's lock for a block device.
type deviceLock struct {
	locked *device.Locked
}

// DefaultLockWait is how long a Volume waits for a device lock before giving
// up, unless WithLockWait says otherwise (volumeSys.lockWait). It is a BOUND,
// not a target: an uncontended lock is taken on the first attempt and costs
// nothing, and the budget is consumed only when another holder has the device.
//
// 30s is chosen against the thing actually being waited for. The longest lock
// hold in this library is a format, whose cost is dominated by the KDF -- and
// the KDF is calibrated to a caller-supplied time, defaulting to 2000ms per
// derivation. A budget of 30s therefore absorbs a normal format several times
// over while still terminating a genuine deadlock in a time an operator will
// sit through. Below about 5s it would start refusing ordinary contention,
// which is the failure this replaces.
const DefaultLockWait = device.DefaultLockWait

// acquireFileLock acquires an exclusive lock on a device, polling with backoff for up to wait on the given clock; a wait of zero or less tries once.
func acquireFileLock(ctx context.Context, path string, wait time.Duration, clk clock.Clock, sys volumeSys) (*deviceLock, error) {
	pinned, err := device.OpenPinned(ctx, "lock the device", path, os.O_RDWR, sys.openFile)
	if err != nil {
		return nil, err
	}
	locked, err := pinned.Lock(ctx, device.LockExclusive, wait, clk, cryptsetupLockDir, device.DefaultOpenLockFile, sys.lockHeld)
	if err != nil {
		_ = pinned.Close()
		return nil, err
	}
	return &deviceLock{locked: locked}, nil
}

// Release releases the file lock
func (l *deviceLock) Release() error {
	if l.locked == nil {
		return nil
	}
	_ = l.locked.Unlock()
	return l.locked.File().Close()
}

// safeUint64ToInt converts uint64 to int safely, returning error on overflow
func safeUint64ToInt(v uint64) (int, error) {
	if v > uint64(math.MaxInt) {
		return 0, ErrInvalidArgument
	}
	return int(v), nil
}

// safeInt64ToUint64 converts int64 to uint64 safely, returning error on negative
func safeInt64ToUint64(v int64) (uint64, error) {
	if v < 0 {
		return 0, ErrInvalidArgument
	}
	return uint64(v), nil
}
