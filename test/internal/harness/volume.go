// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package harness

import (
	"context"
	"crypto"
	"os"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

const (
	// CanonicalPassphrase is used by every fixture that does not care what the passphrase is.
	CanonicalPassphrase = "conformance-test-passphrase"

	// CheapIterations is the sha512 PBKDF2 floor: the cheapest keyslot cost a
	// container formatted for mutation (never byte-compared) can carry.
	CheapIterations = 210_000

	// anyKeyslot makes unlockKeyslot try every keyslot except those with
	// PriorityIgnore.
	anyKeyslot = -1
)

// FormatOptions is the flat option set the fixtures pass to Format.
type FormatOptions struct {
	Device          string
	Passphrase      []byte
	Label           string
	Subsystem       string
	Cipher          string
	CipherMode      string
	KeySize         int
	HashAlgo        string
	SectorSize      int
	KDFType         string
	PBKDFIterTime   int // milliseconds
	PBKDFIterations int
	Argon2Time      int
	Argon2Memory    int
	Argon2Parallel  int
	MetadataSize    int
}

// AddKeyOptions is the flat option set the fixtures pass to AddKey.
type AddKeyOptions struct {
	Keyslot         *int
	KDFType         string
	Hash            string
	Argon2Time      int
	Argon2Memory    int
	Argon2Parallel  int
	PBKDFIterTime   int // milliseconds
	PBKDFIterations int
}

// withVolume opens device for fn and closes it after.
func withVolume(ctx context.Context, device string, fn func(*luks2.Volume) error) error {
	v, err := luks2.Open(ctx, device)
	if err != nil {
		return err
	}
	defer func() { _ = v.Close() }()
	return fn(v)
}

// withSecret holds secret in protected memory for fn.
func withSecret(secret []byte, fn func(enclave.ByteAccess) error) error {
	held, err := enclave.NewMemoryCopy(secret)
	if err != nil {
		return err
	}
	defer func() { _ = held.Destroy() }()
	return fn(held)
}

// unlockKeyslot unlocks v with passphrase through slot, or any slot for anyKeyslot.
func unlockKeyslot(ctx context.Context, v *luks2.Volume, slot int, passphrase []byte) (key *luks2.Key, err error) {
	err = withSecret(passphrase, func(pass enclave.ByteAccess) error {
		if slot == anyKeyslot {
			key, err = v.Unlock(ctx, pass)
		} else {
			key, err = v.UnlockKeyslot(ctx, slot, pass)
		}
		return err
	})
	return key, err
}

// Format formats opts.Device through (*luks2.Volume).Format.
func Format(opts FormatOptions) error {
	ctx := context.Background()
	return withVolume(ctx, opts.Device, func(v *luks2.Volume) error {
		return withSecret(opts.Passphrase, func(pass enclave.ByteAccess) error {
			return v.Format(ctx, pass, FormatParams(opts))
		})
	})
}

// FormatParams converts opts, resolving only the spellings the fixtures pass.
// HashAlgo names the hash of the digest and, for KDFType "" and "pbkdf2", the
// hash of the keyslot too.
func FormatParams(opts FormatOptions) luks2.FormatParams {
	cipher := opts.Cipher
	if cipher != "" {
		mode := opts.CipherMode
		if mode == "" {
			mode = "xts-plain64"
		}
		cipher = cipher + "-" + mode
	}

	hash := hashNamed(opts.HashAlgo)
	kdf := luks2.KDFParams{
		IterTime:   time.Duration(opts.PBKDFIterTime) * time.Millisecond,
		Iterations: opts.PBKDFIterations,
		Time:       opts.Argon2Time,
		MemoryKiB:  opts.Argon2Memory,
		Parallel:   opts.Argon2Parallel,
	}
	switch opts.KDFType {
	case "", "pbkdf2":
		kdf.Type, kdf.Hash = luks2.KDFPBKDF2, hash
	case "pbkdf2-sha256":
		kdf.Type, kdf.Hash = luks2.KDFPBKDF2, crypto.SHA256
	case "pbkdf2-sha512":
		kdf.Type, kdf.Hash = luks2.KDFPBKDF2, crypto.SHA512
	case string(luks2.KDFArgon2i):
		kdf.Type = luks2.KDFArgon2i
	case string(luks2.KDFArgon2id):
		kdf.Type = luks2.KDFArgon2id
	}

	return luks2.FormatParams{
		Label: opts.Label, Subsystem: opts.Subsystem,
		Cipher: cipher, KeySize: opts.KeySize, Hash: hash,
		SectorSize: opts.SectorSize, MetadataSize: opts.MetadataSize,
		KDF: kdf,
	}
}

// hashNamed resolves the hash spellings the fixtures pass; any other is the
// library's default.
func hashNamed(name string) crypto.Hash {
	switch name {
	case "sha256":
		return crypto.SHA256
	case "sha512":
		return crypto.SHA512
	}
	return 0
}

// FormatFast formats path with the library's defaults and a 1 ms PBKDF2 keyslot.
func FormatFast(path, passphrase string) error {
	return Format(FormatOptions{Device: path, Passphrase: []byte(passphrase), KDFType: "pbkdf2", PBKDFIterTime: 1})
}

// FormatWithLibraryCheap formats path with CanonicalPassphrase at
// CheapIterations, for a test that will mutate the container and never compares
// its bytes against cryptsetup's: the UUID and random material are not pinned.
func FormatWithLibraryCheap(t *testing.T, path string) {
	t.Helper()
	if err := Format(FormatOptions{
		Device:          path,
		Passphrase:      []byte(CanonicalPassphrase),
		Cipher:          "aes",
		CipherMode:      "xts-plain64",
		KeySize:         512,
		HashAlgo:        "sha512",
		SectorSize:      512,
		KDFType:         "pbkdf2",
		PBKDFIterations: CheapIterations,
	}); err != nil {
		t.Fatalf("Format failed: %v", err)
	}
}

// AddKey unlocks device with existing, adds a keyslot for newPassphrase and returns it.
func AddKey(device string, existing, newPassphrase []byte, opts *AddKeyOptions) (info luks2.KeyslotInfo, err error) {
	ctx := context.Background()
	err = withVolume(ctx, device, func(v *luks2.Volume) error {
		key, err := unlockKeyslot(ctx, v, anyKeyslot, existing)
		if err != nil {
			return err
		}
		defer key.Destroy()
		return withSecret(newPassphrase, func(pass enclave.ByteAccess) error {
			info, err = v.AddKeyslot(ctx, key, pass, KeyslotParams(opts))
			return err
		})
	})
	return info, err
}

// AddKeyFast is AddKey with a 1 ms PBKDF2 keyslot.
func AddKeyFast(path, existing, newPassphrase string) error {
	_, err := AddKey(path, []byte(existing), []byte(newPassphrase), &AddKeyOptions{KDFType: "pbkdf2", PBKDFIterTime: 1})
	return err
}

// KeyslotParams converts opts, resolving only the spellings the fixtures pass.
// Priority is always PriorityNormal, which is also what the zero value,
// PriorityDefault, gives a new keyslot.
func KeyslotParams(opts *AddKeyOptions) luks2.KeyslotParams {
	if opts == nil {
		return luks2.KeyslotParams{Priority: luks2.PriorityNormal}
	}

	kdf := luks2.KDFParams{
		Hash:       hashNamed(opts.Hash),
		IterTime:   time.Duration(opts.PBKDFIterTime) * time.Millisecond,
		Iterations: opts.PBKDFIterations,
		Time:       opts.Argon2Time,
		MemoryKiB:  opts.Argon2Memory,
		Parallel:   opts.Argon2Parallel,
	}
	switch opts.KDFType {
	case "", "pbkdf2":
		kdf.Type = luks2.KDFPBKDF2
	case string(luks2.KDFArgon2i):
		kdf.Type = luks2.KDFArgon2i
	case string(luks2.KDFArgon2id):
		kdf.Type = luks2.KDFArgon2id
	}
	return luks2.KeyslotParams{Slot: opts.Keyslot, Priority: luks2.PriorityNormal, KDF: kdf}
}

// ChangeKey unlocks slot with oldPass and replaces its credential with newPass
// through (*luks2.Volume).ChangeKeyslot.
func ChangeKey(device string, oldPass, newPass []byte, slot int) error {
	ctx := context.Background()
	return withVolume(ctx, device, func(v *luks2.Volume) error {
		key, err := unlockKeyslot(ctx, v, slot, oldPass)
		if err != nil {
			return err
		}
		defer key.Destroy()
		return withSecret(newPass, func(pass enclave.ByteAccess) error {
			_, err := v.ChangeKeyslot(ctx, key, pass, luks2.KeyslotParams{})
			return err
		})
	})
}

// RemoveKey removes slot after passphrase has unlocked that same slot.
func RemoveKey(device string, passphrase []byte, slot int) error {
	return removeKeyslot(device, passphrase, slot, slot)
}

// KillSlot removes targetSlot after passphrase has unlocked any keyslot.
func KillSlot(device string, passphrase []byte, targetSlot int) error {
	return removeKeyslot(device, passphrase, anyKeyslot, targetSlot)
}

func removeKeyslot(device string, passphrase []byte, verify, target int) error {
	ctx := context.Background()
	return withVolume(ctx, device, func(v *luks2.Volume) error {
		key, err := unlockKeyslot(ctx, v, verify, passphrase)
		if err != nil {
			return err
		}
		key.Destroy()
		return v.RemoveKeyslot(ctx, target)
	})
}

// WriteRawMetadata writes metadata to path's header copies as it stands,
// without the library's validation.
func WriteRawMetadata(t *testing.T, path string, hdr *header.BinaryHeader, metadata *header.Metadata) {
	t.Helper()
	jsonData, err := header.MarshalCanonicalJSON(metadata)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- a test's own image or loop device
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer func() { _ = f.Close() }()
	if err := header.WriteEncodedHeader(f, hdr, jsonData, int(hdr.HeaderSize), (*os.File).Sync); err != nil { // #nosec G115 -- read back from a header ReadHeader bounded
		t.Fatalf("write: %v", err)
	}
}
