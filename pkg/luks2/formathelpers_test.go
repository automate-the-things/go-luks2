// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"context"
	"os"
	"slices"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/internal/af"
	"github.com/jeremyhahn/go-luks2/internal/clock"
	"github.com/jeremyhahn/go-luks2/internal/device"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/internal/integrity"
)

// validateFormatOptionsForTest validates all format options
func validateFormatOptionsForTest(opts formatOptionsForTest) error {
	// Validate device path
	if err := validateDevicePath(opts.Device); err != nil {
		return err
	}

	// Validate passphrase
	if err := validatePassphraseBytes(opts.Passphrase); err != nil {
		return err
	}

	// Validate key size
	if opts.Integrity != "" {
		// An authenticated segment's key is the cipher key followed by the
		// integrity key: one of the combined sizes integrity admits.
		if opts.KeySize%8 != 0 || !slices.Contains(integrity.VolumeKeySizes(), opts.KeySize/8) {
			return ErrInvalidArgument
		}
	} else if err := validateKeySize(opts.KeySize); err != nil {
		return err
	}

	// Validate sector size
	if err := validateSectorSize(opts.SectorSize); err != nil {
		return err
	}

	if err := validateMetadataSize(opts.MetadataSize); err != nil {
		return err
	}

	// Cipher, mode and key size as a combination, and the two labels.
	if err := validateFormatChoices(opts); err != nil {
		return err
	}

	// Validate Argon2 parameters if specified
	if err := validateArgon2CreateCost(opts); err != nil {
		return err
	}

	// Check for integer overflow in size calculations
	if opts.KeySize > 0 {
		keyBytes := opts.KeySize / 8
		afSize := keyBytes * header.AFStripes
		if afSize/header.AFStripes != keyBytes {
			return ErrInvalidArgument
		}
	}

	return nil
}

// The backoff a device lock wait uses, as internal/device.Lock does it.
// Tests assert the acquisition's timing against these.
const (
	lockBackoffMin = device.LockBackoffMin
	lockBackoffMax = device.LockBackoffMax
)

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

// acquireDeviceLock acquires an exclusive lock on a device, waiting up to DefaultLockWait.
func acquireDeviceLock(path string) (*deviceLock, error) {
	return acquireDeviceLockTimeout(path, DefaultLockWait)
}

// acquireDeviceLockTimeout is acquireDeviceLock with an explicit budget, polling with backoff; zero or less tries once.
func acquireDeviceLockTimeout(path string, wait time.Duration) (*deviceLock, error) {
	ctx := context.Background()
	return acquireFileLock(ctx, path, wait, clock.System{}, defaultVolumeSys())
}

// formatWithSys creates a new LUKS2 volume with injectable seams; O_EXCL makes an in-use block device fail with ErrDeviceInUse.
func formatWithSys(opts formatOptionsForTest, sys volumeSys) error {
	ctx := context.Background()
	// Validate options
	if err := validateFormatOptionsForTest(opts); err != nil {
		return err
	}

	// Acquire file lock for exclusive access
	lock, err := acquireFileLock(ctx, opts.Device, DefaultLockWait, sys.clock, sys)
	if err != nil {
		return &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "lock " + opts.Device, Err: err}
	}
	defer func() { _ = lock.Release() }()

	// Set defaults
	if opts.Cipher == "" {
		opts.Cipher = defaultCipherAlgo
	}
	if opts.CipherMode == "" {
		opts.CipherMode = defaultCipherMode
	}
	if opts.KeySize == 0 {
		opts.KeySize = DefaultKeySize
	}
	// Create the keyslot KDF from the options as given, before HashAlgo is defaulted.
	kdfOpts := opts
	if opts.HashAlgo == "" {
		opts.HashAlgo = defaultHashAlgo
	}
	// HashAlgo must be writable (never SHA-1); refused before the KDF or the device.
	if err := refuseSHA1ForCreation(opts.KDFType, opts.HashAlgo, sys.fipsMode()); err != nil {
		return err
	}
	if err := af.ValidateWriteHash(opts.HashAlgo); err != nil {
		return err
	}
	if opts.SectorSize == 0 {
		opts.SectorSize = DefaultSectorSize
	}

	// Claim the device exclusively by reopening the locked descriptor through /proc/self/fd.
	claimed, err := lock.locked.Claim(ctx, "format the device", os.O_RDWR|os.O_EXCL, sys.openFile)
	if err != nil {
		return err
	}
	f := claimed.File()
	defer func() { _ = f.Close() }()

	return formatCore(ctx, f, opts.Device, opts, kdfOpts, sys, func(kdf *header.KDF, keySize int) (enclave.ByteAccess, error) {
		return sys.passphraseKDF(ctx, opts.Passphrase, kdf, keySize)
	})
}

// createMetadata is createMetadataWithArea with the default keyslot-area cipher
// and an area key as long as the volume key.
func createMetadata(kdf, digestKDF *header.KDF, digestValue string, opts formatOptionsForTest,
	masterKeySize, keyslotOffset, keyslot0Size, keyslotsAreaSize, dataOffset int) *header.Metadata {
	area := keyslotAreaChoice{spec: keyslotAreaEncryption, keySize: masterKeySize}
	return createMetadataWithArea(kdf, digestKDF, digestValue, opts, masterKeySize, area,
		keyslotOffset, keyslot0Size, keyslotsAreaSize, dataOffset)
}
