// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/internal/clock"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/fips"
	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/internal/recoverykey"
)

// Keyslot, recovery key and Open helpers for this package's tests. The file has no build
// tag, so the integration tests reach them too.

// keyslotLockWait is how long a keyslot operation waits for the device locks; a variable for tests.
var keyslotLockWait = DefaultLockWait

// lockKeyslotDevice validates the path, opens and locks it once, and returns the
// lock together with the device pinned to the locked descriptor. The caller
// releases the lock.
func lockKeyslotDevice(ctx context.Context, device string, sys volumeSys) (*deviceLock, *keyslotDevice, error) {
	lock, err := acquireFileLock(ctx, device, keyslotLockWait, clock.System{}, sys)
	if err != nil {
		return nil, nil, &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "failed to acquire lock", Err: err}
	}
	dev, err := pinnedKeyslotDevice(lock, device, sys)
	if err != nil {
		_ = lock.Release()
		return nil, nil, err
	}
	return lock, dev, nil
}

// callerArgon2Options returns only the Argon2 costs the caller supplied.
func callerArgon2Options(opts *addKeyOptionsForTest) formatOptionsForTest {
	if opts == nil {
		return formatOptionsForTest{}
	}
	// All three costs, so a negative parallelism reaches validateArgon2CreateCost.
	return formatOptionsForTest{
		KDFType:        baseAddKeyFormatOptions(opts).KDFType,
		Argon2Time:     opts.Argon2Time,
		Argon2Memory:   opts.Argon2Memory,
		Argon2Parallel: opts.Argon2Parallel,
	}
}

// baseAddKeyFormatOptions maps add-key options onto format options; HashAlgo is the caller's Hash or the hash the resolved type names.
func baseAddKeyFormatOptions(opts *addKeyOptionsForTest) formatOptionsForTest {
	return baseAddKeyFormatOptionsWith(opts, fips.Probe)
}

func testKeyForTest(device string, passphrase []byte) error {
	return testKeyForTestWithSys(device, passphrase, defaultVolumeSys())
}

// testKeyForTestWithSys is testKeyForTest, parameterized by sys so this
// package's own tests can inject a seam this test-only helper's fixed
// signature has no room for.
func testKeyForTestWithSys(device string, passphrase []byte, sys volumeSys) error {
	// An existing credential is judged by what can open a keyslot.
	if err := validateDevicePath(device); err != nil {
		return err
	}
	if err := validateExistingCredential(passphrase); err != nil {
		return err
	}

	// One descriptor for the header and every keyslot read (A10).
	f, err := openDevice("read the LUKS2 header", device, os.O_RDONLY, sys)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	_, metadata, err := readHeaderCopyFrom(f, header.PrimaryHeaderOffset)
	if err != nil {
		return &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "failed to read header", Err: err}
	}

	// The passphrase must open a keyslot holding the volume key.
	masterKey, _, err := getVolumeKey(context.Background(), f, device, passphrase, metadata, sys)
	if err != nil {
		// No verdict on the credential: the container may have no usable keyslot.
		return &errs.Error{Kind: errs.KindOf(err, ErrWrongKey), Detail: "could not open " + device + " with this passphrase", Err: err}
	}
	// The key is recovered only to prove the passphrase opens a slot; it is
	// released immediately rather than at the end of a scope that does nothing
	// else with it.
	custody.Release(masterKey)

	return nil
}

// addKeyWithPolicy adds newPassphrase in a new keyslot of the device at a path, unlocking it with existingPassphrase, under an explicit keyslot cost policy (see keyslotCostPolicy).
func addKeyWithPolicy(ctx context.Context, device string, existingPassphrase, newPassphrase []byte, opts *addKeyOptionsForTest, policy keyslotCostPolicy, sys volumeSys) (int, error) {
	if err := addKeyPreflight(device, existingPassphrase, newPassphrase, opts, sys.fipsMode()); err != nil {
		return -1, err
	}

	// Lock the device and keep the locked descriptor for everything below
	// (A10).
	lock, dev, err := lockKeyslotDevice(ctx, device, sys)
	if err != nil {
		return -1, err
	}
	defer func() { _ = lock.Release() }()

	hdr, metadata, err := dev.readHeader()
	if err != nil {
		return -1, &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "failed to read header", Err: err}
	}

	// Recover the volume key; an unbound keyslot proves nothing.
	masterKey, _, err := getVolumeKey(ctx, dev.reader(), device, existingPassphrase, metadata, sys)
	if err != nil {
		return -1, &errs.Error{Kind: errs.KindOf(err, ErrWrongKey), Detail: "failed to unlock with existing passphrase", Err: err}
	}
	defer custody.Release(masterKey)

	return addKeyslotWithMasterKey(ctx, dev, hdr, metadata, masterKey, newPassphrase, opts, policy)
}

// addKeyPreflight is every check addKeyWithPolicy makes before the lock.
func addKeyPreflight(device string, existingPassphrase, newPassphrase []byte, opts *addKeyOptionsForTest, mode fips.Mode) error {
	// The existing credential is judged by what can open a keyslot, the new one by the creation policy.
	if err := validateDevicePath(device); err != nil {
		return err
	}
	if err := validateExistingCredential(existingPassphrase); err != nil {
		return &errs.Error{Kind: errs.KindOf(err, errs.ErrInvalidCredential), Detail: "invalid existing passphrase", Err: err}
	}
	if err := validatePassphraseBytes(newPassphrase); err != nil {
		return &errs.Error{Kind: errs.KindOf(err, errs.ErrInvalidCredential), Detail: "invalid new passphrase", Err: err}
	}
	// No SHA-1 keyslot, refused before the existing keyslot is unlocked --
	// which costs a full KDF derivation -- and before anything is written.
	if opts != nil {
		if err := refuseSHA1ForCreation(opts.KDFType, opts.Hash, mode); err != nil {
			return err
		}
	}

	// A caller-supplied Argon2 cost meets Format's floor, checked before the lock and the unlock.
	if err := validateArgon2CreateCost(callerArgon2Options(opts)); err != nil {
		return err
	}

	return nil
}

// changeKeyWithSys changes the passphrase for a specific keyslot, parameterized by sys so this package's
// tests can inject a seam.
func changeKeyWithSys(device string, oldPassphrase, newPassphrase []byte, keyslot int, sys volumeSys) error {
	ctx := context.Background()
	// Validate inputs
	if err := validateDevicePath(device); err != nil {
		return err
	}
	if err := validateExistingCredential(oldPassphrase); err != nil {
		return &errs.Error{Kind: errs.KindOf(err, errs.ErrInvalidCredential), Detail: "invalid old passphrase", Err: err}
	}
	if err := validatePassphraseBytes(newPassphrase); err != nil {
		return &errs.Error{Kind: errs.KindOf(err, errs.ErrInvalidCredential), Detail: "invalid new passphrase", Err: err}
	}
	if keyslot < 0 || keyslot >= MaxKeyslots {
		return &errs.Error{Kind: ErrKeyslotNotFound, Detail: fmt.Sprintf("%d (must be 0-%d)", keyslot, MaxKeyslots-1)}
	}

	// Lock the device and keep the locked descriptor for everything below:
	// this used to resolve the path six times and write the new material
	// through a raw os.OpenFile (A10).
	lock, dev, err := lockKeyslotDevice(ctx, device, sys)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	// Read existing header and metadata
	hdr, metadata, err := dev.readHeader()
	if err != nil {
		return &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "failed to read header", Err: err}
	}

	// Check that keyslot exists
	slotIDStr := strconv.Itoa(keyslot)
	targetKeyslot, exists := metadata.Keyslots[slotIDStr]
	if !exists {
		return &errs.Error{Kind: ErrKeyslotNotFound, Detail: fmt.Sprintf("keyslot %d does not exist", keyslot)}
	}

	// Unlock with old passphrase to get master key
	masterKey, err := unlockKeyslotFrom(ctx, dev.reader(), slotIDStr, oldPassphrase, targetKeyslot, metadata.Digests, metadata.Segments, sys)
	if err != nil {
		return &errs.Error{Kind: errs.KindOf(err, ErrWrongKey), Detail: fmt.Sprintf("old passphrase does not match keyslot %d", keyslot), Err: err}
	}
	defer custody.Release(masterKey)

	return changeKeyslotCore(ctx, dev, hdr, metadata, slotIDStr, keyslot, targetKeyslot, masterKey, newPassphrase, nil, PriorityDefault)
}

// listKeyslotsForTest returns information about all active keyslots
func listKeyslotsForTest(device string) ([]KeyslotInfo, error) {
	if err := validateDevicePath(device); err != nil {
		return nil, err
	}

	_, metadata, err := readHeaderForTest(device)
	if err != nil {
		return nil, &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "failed to read header", Err: err}
	}

	return listKeyslotsFrom(metadata)
}

// getMasterKey returns the master key in protected memory, which the caller must Destroy; a keyslot that could not be tried is reported over a verification failure, and FIPS-only refusals as FIPSImportRequiredError.
func getMasterKey(device string, passphrase []byte, metadata *header.Metadata, sys volumeSys) (enclave.ByteAccess, error) {
	f, err := openDevice("read the keyslot area", device, os.O_RDONLY, sys)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	masterKey, _, err := getMasterKeySlot(context.Background(), f, device, passphrase, metadata, header.VolumeKeyScanOrder(metadata), sys)
	return masterKey, err
}

// unlockKeyslot unlocks keyslotID with the passphrase and returns the master key in protected memory; every intermediate secret is destroyed on every path.
func unlockKeyslot(ctx context.Context, device string, keyslotID string, passphrase []byte, keyslot *header.Keyslot, digests map[string]*header.Digest, segments map[string]*header.Segment, sys volumeSys) (enclave.ByteAccess, error) {
	f, err := openDevice("read the keyslot area", device, os.O_RDONLY, sys)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	return unlockKeyslotFrom(ctx, f, keyslotID, passphrase, keyslot, digests, segments, sys)
}

// verifyMasterKey verifies a key from keyslotID against the digests naming that keyslot, trying each and skipping errors like mismatches; no naming digest is ErrInvalidHeader, and every failure looks the same.
func verifyMasterKey(ctx context.Context, masterKey enclave.ByteAccess, keyslotID string, digests map[string]*header.Digest) error {
	return verifyMasterKeyWithFIPS(ctx, masterKey, keyslotID, digests, fips.Probe)
}

// withTestSys replaces the sys Open would otherwise default, for a test that
// needs a seam Open's public options have no room for.
func withTestSys(sys volumeSys) Option {
	return func(o *options) { o.sys = &sys }
}

// isPowerOf2 checks if a number is a power of 2
func isPowerOf2(n int) bool {
	return header.IsPowerOf2(n)
}

// parseLegacyRecoveryKey decodes a formatted recovery key into its key material in protected memory, for volumes whose keyslot holds the decoded bytes; use ParseRecoveryKey otherwise.
func parseLegacyRecoveryKey(formatted string) (enclave.ByteAccess, error) {
	if len(formatted) == 0 {
		return nil, &errs.Error{Kind: errs.ErrInvalidCredential, Detail: "recovery key is empty"}
	}

	// One copy, into locked memory. []byte(formatted) is the last ordinary
	// allocation the key sees, and custody.Adopt's enclave takes ownership of it
	// and wipes it.
	held, err := custody.Adopt("recovery key", []byte(formatted))
	if err != nil {
		return nil, err
	}
	defer custody.Release(held)

	return recoverykey.Decode(custody, held)
}

// keyslotDeclaredForAllSegments reports whether keyslot id's digests together name every data segment.
func keyslotDeclaredForAllSegments(metadata *header.Metadata, id string) bool {
	var bound []string
	for _, digest := range metadata.Digests {
		if digestCovers(digest, id) {
			bound = append(bound, digest.Segments...)
		}
	}
	for _, segment := range dataSegmentIDs(metadata) {
		if !slices.Contains(bound, segment) {
			return false
		}
	}
	return true
}

// recoveredKeyBoundToSegment reports whether key matches a digest naming both keyslotID and segmentID.
func recoveredKeyBoundToSegment(metadata *header.Metadata, keyslotID, segmentID string, key enclave.ByteAccess) bool {
	if metadata == nil || key == nil || metadata.Segments[segmentID] == nil {
		return false
	}
	for _, id := range sortedDigestIDs(metadata.Digests) {
		digest := metadata.Digests[id]
		if !digestCovers(digest, keyslotID) || !slices.Contains(digest.Segments, segmentID) {
			continue
		}
		if _, matched := evaluateDigest(key, digest, fips.Probe); matched {
			return true
		}
	}
	return false
}
