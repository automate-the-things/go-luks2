// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package luks2_test

import (
	"bytes"
	"os"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/jeremyhahn/go-luks2/test/internal/harness"
)

const (
	canonicalPassphrase      = harness.CanonicalPassphrase
	canonicalCheapIterations = harness.CheapIterations
)

// The shared harness helpers under the short names this package's tests use.
type (
	FormatOptions = harness.FormatOptions
	AddKeyOptions = harness.AddKeyOptions
)

var (
	IsUnlocked                = harness.MappingActive
	GetMappedDevicePath       = harness.MappingPath
	waitForNode               = harness.WaitForMapping
	requireRoot               = harness.RequireRoot
	requireCryptsetupDeclared = harness.RequireCryptsetup

	Format           = harness.Format
	AddKey           = harness.AddKey
	changeKeyForTest = harness.ChangeKey
	removeKeyForTest = harness.RemoveKey
	killSlotForTest  = harness.KillSlot

	canonicalImage             = harness.CanonicalImage
	formatWithLibraryCheap     = harness.FormatWithLibraryCheap
	formatWithCryptsetupForced = harness.FormatWithCryptsetupForced
	cryptsetupRun              = harness.RunCryptsetup
	lockFileFor                = harness.CryptsetupLockFile
)

// Unlock, Lock and releaseVolume are functions because volumename_test.go keys on their names.
func Unlock(device string, passphrase []byte, name string) error {
	return runSuite.UnlockVolume(device, passphrase, name)
}

func Lock(name string) error { return harness.LockVolume(name) }

// releaseVolume retries lock until volumeName's mapping is gone and fails the test if it remains; lock is written at the call site for volumename_test.go's audit.
func releaseVolume(t *testing.T, volumeName string, lock func() error) {
	t.Helper()
	harness.ReleaseMapping(t, volumeName, lock)
}

// formatWithCryptsetupCheap formats a cryptsetup container for a test that
// does NOT compare bytes: see harness.FormatWithCryptsetupForced.
func formatWithCryptsetupCheap(t *testing.T, path string) {
	t.Helper()
	formatWithCryptsetupForced(t, path, canonicalCheapIterations)
}

// readJSONArea returns the JSON of a header copy, without its NUL
// terminator or the zero padding that follows.
func readJSONArea(t *testing.T, path string) []byte {
	t.Helper()

	f, err := os.Open(path) // #nosec G304 -- path is under t.TempDir()
	if err != nil {
		t.Fatalf("failed to open %s: %v", path, err)
	}
	defer func() { _ = f.Close() }()

	buf := make([]byte, header.DefaultSize)
	if _, err := f.ReadAt(buf, header.HeaderSize); err != nil {
		t.Fatalf("failed to read the JSON area of %s: %v", path, err)
	}
	end := bytes.IndexByte(buf, 0)
	if end < 0 {
		t.Fatalf("the JSON area of %s has no NUL terminator", path)
	}
	return buf[:end]
}

// formattedLoop formats a fresh image attached to a loop device and returns the
// loop device and the image path.
func formattedLoop(t *testing.T) (loop, image string) {
	t.Helper()
	requireRoot(t)

	image = canonicalImage(t, "formatted-loop.img")
	loopDev, err := harness.SetupLoopDevice(image)
	if err != nil {
		t.Fatalf("SetupLoopDevice: %v", err)
	}
	t.Cleanup(func() { _ = harness.DetachLoopDevice(loopDev) })
	if err := Format(FormatOptions{
		Device: loopDev, Passphrase: []byte(canonicalPassphrase),
		KDFType: "pbkdf2", PBKDFIterTime: 1,
	}); err != nil {
		t.Fatalf("Format: %v", err)
	}
	return loopDev, image
}

// stampTokens replaces a container's token map verbatim through internal/header's codec, bypassing ImportToken's canonicalization.
func stampTokens(t *testing.T, path string, tokens map[string]*luks2.LegacyToken) {
	t.Helper()

	hdr, metadata, err := harness.ReadHeader(path)
	if err != nil {
		t.Fatalf("ReadHeader: %v", err)
	}
	metadata.Tokens = tokens

	jsonData, area, err := header.EncodeMetadata(hdr, metadata)
	if err != nil {
		t.Fatalf("EncodeMetadata: %v", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer func() { _ = f.Close() }()
	if err := header.WriteEncodedHeader(f, hdr, jsonData, area, (*os.File).Sync); err != nil {
		t.Fatalf("WriteEncodedHeader: %v", err)
	}
}

// tokenIDVolume writes a container whose token map carries the given keys verbatim.
func tokenIDVolume(t *testing.T, name string, keys ...string) string {
	t.Helper()

	path := canonicalImage(t, name)
	if err := Format(FormatOptions{
		Device:        path,
		Passphrase:    []byte("token-id-fixture-passphrase"),
		Cipher:        "aes",
		CipherMode:    "xts-plain64",
		KeySize:       512,
		HashAlgo:      "sha512",
		SectorSize:    512,
		KDFType:       "pbkdf2",
		PBKDFIterTime: 1,
	}); err != nil {
		t.Fatalf("Format: %v", err)
	}

	tokens := make(map[string]*luks2.LegacyToken, len(keys))
	for _, key := range keys {
		tokens[key] = &luks2.LegacyToken{Type: "written-as-" + key, Keyslots: []string{"0"}}
	}
	stampTokens(t, path, tokens)
	return path
}
