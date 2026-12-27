// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package harness

import (
	"crypto"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// opens reports whether passphrase unlocks a keyslot of path.
func opens(path, passphrase string) bool {
	return TestKey(path, []byte(passphrase)) == nil
}

func TestKeyslotHelpersOnAnImage(t *testing.T) {
	const first, second, third = "first-pass", "second-pass", "third-pass"
	path := CreateImage(t, "keyslots.img", 32, nil)
	if err := FormatFast(path, first); err != nil {
		t.Fatalf("FormatFast: %v", err)
	}
	if err := AddKeyFast(path, first, second); err != nil {
		t.Fatalf("AddKeyFast: %v", err)
	}
	slot := 4
	info, err := AddKey(path, []byte(first), []byte(third),
		&AddKeyOptions{Keyslot: &slot, KDFType: "pbkdf2", PBKDFIterTime: 1})
	if err != nil || info.ID != slot {
		t.Fatalf("AddKey = slot %d, %v; want slot %d", info.ID, err, slot)
	}

	if err := ChangeKey(path, []byte(first), []byte("changed-pass"), 0); err != nil {
		t.Fatalf("ChangeKey: %v", err)
	}
	if opens(path, first) || !opens(path, "changed-pass") {
		t.Error("ChangeKey did not replace the credential of slot 0")
	}

	if err := RemoveKey(path, []byte(second), slot); err == nil {
		t.Error("RemoveKey removed a slot its passphrase does not open")
	}
	if err := RemoveKey(path, []byte(second), 1); err != nil || opens(path, second) {
		t.Errorf("RemoveKey: %v, or the slot still opens", err)
	}
	if err := KillSlot(path, []byte("changed-pass"), slot); err != nil || opens(path, third) {
		t.Errorf("KillSlot: %v, or the slot still opens", err)
	}
}

func TestVolumeHelpersReportFailures(t *testing.T) {
	const pass, wrong = "right-pass", "wrong-pass"
	path := CreateImage(t, "failures.img", 32, nil)
	if err := FormatFast(path, pass); err != nil {
		t.Fatalf("FormatFast: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "missing.img")

	for name, call := range map[string]func() error{
		"format a missing file":     func() error { return FormatFast(missing, pass) },
		"add with a wrong key":      func() error { return AddKeyFast(path, wrong, "new-pass") },
		"add to a missing file":     func() error { return AddKeyFast(missing, pass, "new-pass") },
		"change with a wrong key":   func() error { return ChangeKey(path, []byte(wrong), []byte("new-pass"), 0) },
		"remove with a wrong key":   func() error { return RemoveKey(path, []byte(wrong), 0) },
		"kill with a wrong key":     func() error { return KillSlot(path, []byte(wrong), 0) },
		"format with an empty pass": func() error { return FormatFast(path, "") },
	} {
		if call() == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if !opens(path, pass) {
		t.Error("a refused call changed the container")
	}
}

func TestFormatParamsConvertsTheFixtureSpellings(t *testing.T) {
	for name, tc := range map[string]struct {
		opts         FormatOptions
		cipher       string
		digest, slot crypto.Hash
		kdf          luks2.KDFType
	}{
		"defaults":         {FormatOptions{}, "", 0, 0, luks2.KDFPBKDF2},
		"cipher, no mode":  {FormatOptions{Cipher: "aes"}, "aes-xts-plain64", 0, 0, luks2.KDFPBKDF2},
		"cipher and mode":  {FormatOptions{Cipher: "aes", CipherMode: "cbc-essiv:sha256"}, "aes-cbc-essiv:sha256", 0, 0, luks2.KDFPBKDF2},
		"hash":             {FormatOptions{HashAlgo: "sha512", KDFType: "pbkdf2"}, "", crypto.SHA512, crypto.SHA512, luks2.KDFPBKDF2},
		"keyslot hash 256": {FormatOptions{HashAlgo: "sha512", KDFType: "pbkdf2-sha256"}, "", crypto.SHA512, crypto.SHA256, luks2.KDFPBKDF2},
		"keyslot hash 512": {FormatOptions{HashAlgo: "sha256", KDFType: "pbkdf2-sha512"}, "", crypto.SHA256, crypto.SHA512, luks2.KDFPBKDF2},
		"argon2i":          {FormatOptions{HashAlgo: "sha256", KDFType: "argon2i"}, "", crypto.SHA256, 0, luks2.KDFArgon2i},
		"argon2id":         {FormatOptions{KDFType: "argon2id"}, "", 0, 0, luks2.KDFArgon2id},
	} {
		got := FormatParams(tc.opts)
		if got.Cipher != tc.cipher || got.Hash != tc.digest || got.KDF.Hash != tc.slot || got.KDF.Type != tc.kdf {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := FormatParams(FormatOptions{PBKDFIterTime: 100}).KDF.IterTime; got != 100*time.Millisecond {
		t.Errorf("IterTime = %v, want 100ms", got)
	}
}

func TestKeyslotParamsConvertsTheFixtureSpellings(t *testing.T) {
	for name, tc := range map[string]struct {
		opts *AddKeyOptions
		kdf  luks2.KDFType
		hash crypto.Hash
	}{
		"none":     {nil, "", 0},
		"defaults": {&AddKeyOptions{}, luks2.KDFPBKDF2, 0},
		"pbkdf2":   {&AddKeyOptions{KDFType: "pbkdf2", Hash: "sha256"}, luks2.KDFPBKDF2, crypto.SHA256},
		"argon2i":  {&AddKeyOptions{KDFType: "argon2i"}, luks2.KDFArgon2i, 0},
		"argon2id": {&AddKeyOptions{KDFType: "argon2id"}, luks2.KDFArgon2id, 0},
	} {
		got := KeyslotParams(tc.opts)
		if got.KDF.Type != tc.kdf || got.KDF.Hash != tc.hash || got.Priority != luks2.PriorityNormal {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// TestWriteRawMetadataSkipsValidation writes an iteration count the library
// would refuse to create and reads it back.
func TestWriteRawMetadataSkipsValidation(t *testing.T) {
	path := CanonicalImage(t, "raw.img")
	FormatWithLibraryCheap(t, path)
	hdr, metadata, err := ReadHeader(path)
	if err != nil {
		t.Fatalf("ReadHeader: %v", err)
	}
	iterations := 1000
	metadata.Keyslots["0"].KDF.Iterations = &iterations
	WriteRawMetadata(t, path, hdr, metadata)

	_, got, err := ReadHeader(path)
	if err != nil {
		t.Fatalf("reading back: %v", err)
	}
	if n := got.Keyslots["0"].KDF.Iterations; n == nil || *n != iterations {
		t.Errorf("iterations read back as %v, want %d", n, iterations)
	}
}

func TestFormatWithCryptsetupForcedWritesTheCount(t *testing.T) {
	RequireCryptsetup(t)
	path := CanonicalImage(t, "forced.img")
	FormatWithCryptsetupForced(t, path, 1000)
	_, metadata, err := ReadHeader(path)
	if err != nil {
		t.Fatalf("ReadHeader: %v", err)
	}
	if n := metadata.Keyslots["0"].KDF.Iterations; n == nil || *n != 1000 {
		t.Errorf("iterations = %v, want 1000", n)
	}
	if !opens(path, CanonicalPassphrase) {
		t.Error("the canonical passphrase does not open the container")
	}
}
