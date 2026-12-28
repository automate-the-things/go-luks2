// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"context"
	"os"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/internal/af"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/header"
)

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
