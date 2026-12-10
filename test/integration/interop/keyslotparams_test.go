// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package interop_test

import (
	"context"
	"crypto"
	"crypto/pbkdf2"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/jeremyhahn/go-luks2/test/internal/harness"
)

// Keyslot-parameter interoperability with cryptsetup, both ways: a keyslot
// area cipher other than the default, and the digest a FIPS migration
// rewrites at the hash MigrateParams.KDF names.

// keyslotParamsJSON is the part of the LUKS2 JSON metadata these tests read.
type keyslotParamsJSON struct {
	Keyslots map[string]struct {
		Type string `json:"type"`
		Area struct {
			Encryption string `json:"encryption"`
			KeySize    int    `json:"key_size"`
		} `json:"area"`
	} `json:"keyslots"`
	Digests map[string]struct {
		Type string `json:"type"`
		Hash string `json:"hash"`
	} `json:"digests"`
}

// readKeyslotParamsJSON reads the current header copy through go-luks2.
func readKeyslotParamsJSON(t *testing.T, device string) keyslotParamsJSON {
	t.Helper()
	ctx := context.Background()
	v, err := luks2.Open(ctx, device)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = v.Close() }()
	h, err := v.Header(ctx)
	if err != nil {
		t.Fatalf("Header: %v", err)
	}
	raw, err := h.MarshalJSON()
	if err != nil {
		t.Fatalf("Header.MarshalJSON: %v", err)
	}
	var out keyslotParamsJSON
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode header JSON: %v", err)
	}
	return out
}

// formatWithKeyslotCipher formats device through go-luks2 with the given
// keyslot-area cipher and key size (bits) and a cheap PBKDF2 keyslot.
func formatWithKeyslotCipher(t *testing.T, device, cipher string, bits int) {
	t.Helper()
	ctx := context.Background()
	v, err := luks2.Open(ctx, device)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = v.Close() }()
	pass, err := enclave.NewMemoryCopy([]byte(matrixPassphrase))
	if err != nil {
		t.Fatalf("NewMemoryCopy: %v", err)
	}
	defer func() { _ = pass.Destroy() }()
	err = v.Format(ctx, pass, luks2.FormatParams{
		KDF:            luks2.KDFParams{Type: luks2.KDFPBKDF2, IterTime: time.Millisecond},
		KeyslotCipher:  cipher,
		KeyslotKeySize: bits,
	})
	if err != nil {
		t.Fatalf("Format(KeyslotCipher %s/%d): %v", cipher, bits, err)
	}
}

// dumpShowsKeyslotCipher reports whether luksDump's keyslot section names
// cipher as the keyslot area's cipher.
func dumpShowsKeyslotCipher(dump, cipher string) bool {
	_, keyslots, ok := strings.Cut(dump, "Keyslots:")
	if !ok {
		return false
	}
	keyslots, _, _ = strings.Cut(keyslots, "Tokens:")
	for _, line := range strings.Split(keyslots, "\n") {
		field, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && strings.TrimSpace(field) == "Cipher" && strings.TrimSpace(value) == cipher {
			return true
		}
	}
	return false
}

func TestCryptsetupKeyslotCipherOpensInGoLUKS2(t *testing.T) {
	requireCryptsetupDeclared(t)
	defer parallel(t)()

	const cipher = "aes-cbc-essiv:sha256"
	loop := csVolume(t, "--keyslot-cipher", cipher, "--keyslot-key-size", "256")

	assertGoOpensOnly(t, loop, matrixPassphrase, matrixNew)
	assertDataRoundTrip(t, loop, []byte(matrixPassphrase))

	meta := readKeyslotParamsJSON(t, loop)
	if len(meta.Keyslots) == 0 {
		t.Fatal("header carries no keyslot")
	}
	for id, ks := range meta.Keyslots {
		if ks.Area.Encryption != cipher {
			t.Errorf("keyslot %s area.encryption = %q, want %q", id, ks.Area.Encryption, cipher)
		}
		if ks.Area.KeySize != 32 {
			t.Errorf("keyslot %s area.key_size = %d, want 32", id, ks.Area.KeySize)
		}
	}
}

func TestGoLUKS2KeyslotCipherOpensInCryptsetup(t *testing.T) {
	requireCryptsetupDeclared(t)
	for _, tc := range []struct {
		cipher string
		bits   int
	}{
		{"aes-cbc-essiv:sha256", 256},
		{"aes-xts-plain64", 256},
	} {
		t.Run(tc.cipher+"/"+strconv.Itoa(tc.bits), func(t *testing.T) {
			defer parallel(t)()

			loop, _ := activationLoop(t, "matrix.img", 96, nil)
			formatWithKeyslotCipher(t, loop, tc.cipher, tc.bits)

			meta := readKeyslotParamsJSON(t, loop)
			for id, ks := range meta.Keyslots {
				if ks.Area.Encryption != tc.cipher || ks.Area.KeySize != tc.bits/8 {
					t.Errorf("keyslot %s area = %s/%d bytes, want %s/%d bytes",
						id, ks.Area.Encryption, ks.Area.KeySize, tc.cipher, tc.bits/8)
				}
			}

			if !csOpens(t, loop, []byte(matrixPassphrase)) {
				t.Fatalf("cryptsetup open --test-passphrase refuses a go-luks2 volume with keyslot cipher %s", tc.cipher)
			}
			dump := mustCryptsetupPassphrase(t, "", "luksDump", loop)
			if !dumpShowsKeyslotCipher(dump, tc.cipher) {
				t.Errorf("luksDump does not show keyslot cipher %s:\n%s", tc.cipher, dump)
			}
			assertDataRoundTrip(t, loop, []byte(matrixPassphrase))
		})
	}
}

func TestMigrationDigestParameter(t *testing.T) {
	requireCryptsetupDeclared(t)
	defer parallel(t)()

	// A PBKDF2-SHA1 digest is not FIPS-approved, so the migration rewrites
	// it, at the hash MigrateParams.KDF names. cryptsetup formats at its
	// defaults and the test rewrites digest 0 as PBKDF2-SHA1 over the volume
	// key, so the fixture needs no SHA-1 support from the host's cryptsetup.
	loop, _ := activationLoop(t, "matrix.img", 96, nil)
	args := append([]string{"luksFormat", "--type", "luks2", "--key-file", matrixKeyFile(t, []byte(matrixPassphrase))}, matrixCheap...)
	if out, ok := cryptsetupWithStdin(t, "", append(args, loop)...); !ok {
		t.Fatalf("cryptsetup luksFormat failed:\n%s", out)
	}
	rewriteDigestAsSHA1(t, loop)
	if !csOpens(t, loop, []byte(matrixPassphrase)) {
		t.Fatal("cryptsetup open --test-passphrase refuses the PBKDF2-SHA1 digest fixture")
	}

	ctx := context.Background()
	v, err := luks2.Open(ctx, loop)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	pass, err := enclave.NewMemoryCopy([]byte(matrixPassphrase))
	if err != nil {
		_ = v.Close()
		t.Fatalf("NewMemoryCopy: %v", err)
	}
	m, err := v.MigrateToFIPS(ctx, pass, luks2.MigrateParams{
		KDF: luks2.KDFParams{Type: luks2.KDFPBKDF2, Hash: crypto.SHA512, IterTime: 10 * time.Millisecond},
	})
	_ = pass.Destroy()
	_ = v.Close()
	if err != nil {
		t.Fatalf("MigrateToFIPS: %v", err)
	}
	if len(m.MigratedDigests) == 0 {
		t.Fatal("MigrateToFIPS migrated no digest of a PBKDF2-SHA1 volume")
	}

	meta := readKeyslotParamsJSON(t, loop)
	for _, id := range m.MigratedDigests {
		d, ok := meta.Digests[strconv.Itoa(id)]
		if !ok {
			t.Fatalf("migrated digest %d is not in the header", id)
		}
		if d.Type != "pbkdf2" || d.Hash != "sha512" {
			t.Errorf("digest %d = %s/%s, want pbkdf2/sha512", id, d.Type, d.Hash)
		}
	}

	if err := harness.TestKey(loop, []byte(matrixPassphrase)); err != nil {
		t.Fatalf("go-luks2 does not open the migrated volume: %v", err)
	}
	if !csOpens(t, loop, []byte(matrixPassphrase)) {
		t.Fatal("cryptsetup open --test-passphrase refuses the migrated volume")
	}
}

// rewriteDigestAsSHA1 rewrites digest 0 of the cryptsetup volume on device as
// a PBKDF2-SHA1 digest over its volume key, which cryptsetup dumps.
func rewriteDigestAsSHA1(t *testing.T, device string) {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "vk")
	if out, ok := cryptsetupWithStdin(t, matrixPassphrase, "luksDump", "--dump-volume-key",
		"--volume-key-file", path, "--batch-mode", device); !ok {
		t.Fatalf("cryptsetup luksDump --dump-volume-key failed:\n%s", out)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("opening the volume key directory: %v", err)
	}
	defer func() { _ = root.Close() }()
	key, err := root.ReadFile("vk")
	if err != nil {
		t.Fatalf("reading the dumped volume key: %v", err)
	}
	defer clear(key)
	if err := root.Remove("vk"); err != nil {
		t.Fatalf("removing the dumped volume key: %v", err)
	}

	hdr, metadata, err := harness.ReadHeader(device)
	if err != nil {
		t.Fatalf("ReadHeader: %v", err)
	}
	digest, ok := metadata.Digests["0"]
	if !ok {
		t.Fatal("the cryptsetup volume has no digest 0")
	}
	salt, err := base64.StdEncoding.DecodeString(digest.Salt)
	if err != nil {
		t.Fatalf("digest salt: %v", err)
	}
	const iterations = 1000
	sum, err := pbkdf2.Key(crypto.SHA1.New, string(key), salt, iterations, crypto.SHA1.Size())
	if err != nil {
		t.Fatalf("deriving the sha1 digest: %v", err)
	}
	digest.Hash, digest.Iterations = "sha1", iterations
	digest.Digest = base64.StdEncoding.EncodeToString(sum)
	hdr.SequenceID++
	writeRawMetadata(t, device, hdr, metadata)
}
