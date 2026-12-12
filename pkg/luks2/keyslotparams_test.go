//go:build !integration

package luks2

import (
	"bytes"
	"context"
	"crypto"
	"crypto/fips140"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/internal/fips"
)

// unknownAreaSpec is a cipher specification the keyslot area does not support.
const unknownAreaSpec = "serpent-xts-plain64"

// formatWithKeyslotArea formats a fresh image with the given keyslot-area
// parameters, then reopens it and unlocks it with the passphrase.
// cbcRefusedInThisProcess reports whether spec is an AES-CBC keyslot area
// this process refuses: under GODEBUG=fips140=only the volume runs in FIPS
// 140-3 mode, where only AES-XTS wraps keyslots.
func cbcRefusedInThisProcess(spec string) bool {
	return fips140.Enabled() && strings.HasPrefix(spec, "aes-cbc")
}

// assertFIPSRefusal fails t unless err is the FIPS-mode keyslot-area refusal.
func assertFIPSRefusal(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrUnsupported) || !errors.Is(err, ErrFIPSNotApproved) {
		t.Fatalf("%s in FIPS mode = %v, want ErrUnsupported and ErrFIPSNotApproved", what, err)
	}
}

// assertFormatRefusedInFIPS pins that, in a FIPS-mode process, Format
// refuses the keyslot area spec/bits before writing the device.
func assertFormatRefusedInFIPS(t *testing.T, name, spec string, bits int) {
	t.Helper()
	path := newImage(t, name)
	before := readAreaBytes(t, path, 0, goldenPrefixBytes)
	v, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = v.Close() }()
	pass := newTestPassphrase(t)
	defer func() { _ = pass.Destroy() }()
	err = v.Format(context.Background(), pass, FormatParams{
		KeyslotCipher:  spec,
		KeyslotKeySize: bits,
		KDF:            KDFParams{Type: KDFPBKDF2, IterTime: time.Millisecond},
	})
	assertFIPSRefusal(t, "Format("+spec+")", err)
	if !bytes.Equal(before, readAreaBytes(t, path, 0, goldenPrefixBytes)) {
		t.Fatal("the refused Format wrote to the device")
	}
}

func formatWithKeyslotArea(t *testing.T, name, spec string, bits int) string {
	t.Helper()
	path := newImage(t, name)
	v, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	pass := newTestPassphrase(t)
	defer func() { _ = pass.Destroy() }()
	if err := v.Format(context.Background(), pass, FormatParams{
		KeyslotCipher:  spec,
		KeyslotKeySize: bits,
		KDF:            KDFParams{Type: KDFPBKDF2, IterTime: time.Millisecond},
	}); err != nil {
		t.Fatalf("Format(%s/%d) failed: %v", spec, bits, err)
	}
	if err := v.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	reopened, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	key, err := reopened.Unlock(context.Background(), pass)
	if err != nil {
		t.Fatalf("Unlock after Format(%s/%d) failed: %v", spec, bits, err)
	}
	key.Destroy()
	return path
}

func assertKeyslotArea(t *testing.T, path, slot, spec string, keyBytes int) {
	t.Helper()
	_, metadata, err := readHeaderForTest(path)
	if err != nil {
		t.Fatalf("readHeaderForTest failed: %v", err)
	}
	area := metadata.Keyslots[slot].Area
	if area.Encryption != spec || area.KeySize != keyBytes {
		t.Fatalf("keyslot %s area = %s/%d bytes, want %s/%d", slot, area.Encryption, area.KeySize, spec, keyBytes)
	}
}

func TestFormatWritesTheChosenKeyslotArea(t *testing.T) {
	defer parallel(t)()
	for _, tc := range []struct {
		name, spec string
		bits, want int
		wantSpec   string
	}{
		{"cbc-essiv-256", "aes-cbc-essiv:sha256", 256, 32, "aes-cbc-essiv:sha256"},
		{"xts-256", "aes-xts-plain64", 256, 32, "aes-xts-plain64"},
		{"cbc-default-size", "aes-cbc-essiv:sha256", 0, 32, "aes-cbc-essiv:sha256"},
		{"defaults", "", 0, 64, "aes-xts-plain64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if cbcRefusedInThisProcess(tc.spec) {
				assertFormatRefusedInFIPS(t, "keyslot-area-"+tc.name+".img", tc.spec, tc.bits)
				return
			}
			path := formatWithKeyslotArea(t, "keyslot-area-"+tc.name+".img", tc.spec, tc.bits)
			assertKeyslotArea(t, path, "0", tc.wantSpec, tc.want)
		})
	}
}

func TestAddKeyslotWritesTheChosenKeyslotArea(t *testing.T) {
	defer parallel(t)()
	path := formatWithKeyslotArea(t, "keyslot-area-add.img", "", 0)
	v, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = v.Close() }()
	pass := newTestPassphrase(t)
	defer func() { _ = pass.Destroy() }()
	key, err := v.Unlock(context.Background(), pass)
	if err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	defer key.Destroy()

	added := newPassphraseEnclave(t, "a cbc keyslot credential")
	defer func() { _ = added.Destroy() }()
	before := fileDigest(t, path)
	info, err := v.AddKeyslot(context.Background(), key, added, KeyslotParams{
		KeyslotCipher:  "aes-cbc-essiv:sha256",
		KeyslotKeySize: 128,
		KDF:            KDFParams{Type: KDFPBKDF2, IterTime: time.Millisecond},
	})
	if cbcRefusedInThisProcess("aes-cbc-essiv:sha256") {
		assertFIPSRefusal(t, "AddKeyslot(aes-cbc-essiv:sha256)", err)
		if fileDigest(t, path) != before {
			t.Fatal("the refused AddKeyslot wrote to the device")
		}
	} else {
		if err != nil {
			t.Fatalf("AddKeyslot failed: %v", err)
		}
		recovered, err := v.UnlockKeyslot(context.Background(), info.ID, added)
		if err != nil {
			t.Fatalf("UnlockKeyslot on the added slot failed: %v", err)
		}
		recovered.Destroy()
		assertKeyslotArea(t, path, "1", "aes-cbc-essiv:sha256", 16)
	}
	assertKeyslotArea(t, path, "0", "aes-xts-plain64", 64)

	if _, err := v.AddKeyslot(context.Background(), key, added, KeyslotParams{
		KeyslotCipher: unknownAreaSpec,
		KDF:           KDFParams{Type: KDFPBKDF2, IterTime: time.Millisecond},
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("AddKeyslot with an unknown keyslot cipher = %v, want ErrUnsupported", err)
	}
}

// TestEveryKeyslotWriterTakesTheKeyslotCipher pins that AddRecoveryKey and
// Enroll, like AddKeyslot, write the keyslot area KeyslotParams names.
func TestEveryKeyslotWriterTakesTheKeyslotCipher(t *testing.T) {
	defer parallel(t)()
	params := KeyslotParams{
		KeyslotCipher:  "aes-cbc-essiv:sha256",
		KeyslotKeySize: 128,
		KDF:            KDFParams{Type: KDFPBKDF2, IterTime: time.Millisecond},
	}
	for _, tc := range []struct {
		name string
		add  func(t *testing.T, v *Volume, key *Key) (int, error)
	}{
		{"AddRecoveryKey", func(t *testing.T, v *Volume, key *Key) (int, error) {
			rk, err := NewRecoveryKey()
			if err != nil {
				t.Fatalf("NewRecoveryKey failed: %v", err)
			}
			defer rk.Destroy()
			e, err := v.AddRecoveryKey(context.Background(), key, rk, params)
			if err != nil {
				return 0, err
			}
			return e.Keyslot.ID, nil
		}},
		{"Enroll", func(t *testing.T, v *Volume, key *Key) (int, error) {
			e, err := v.Enroll(context.Background(), key, &fakeKeyProvider{credential: []byte("a cbc enrolled credential")}, params)
			if err != nil {
				return 0, err
			}
			return e.Keyslot.ID, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := formatWithKeyslotArea(t, "keyslot-area-writer.img", "", 0)
			v, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
			if err != nil {
				t.Fatalf("Open failed: %v", err)
			}
			defer func() { _ = v.Close() }()
			pass := newTestPassphrase(t)
			defer func() { _ = pass.Destroy() }()
			key, err := v.Unlock(context.Background(), pass)
			if err != nil {
				t.Fatalf("Unlock failed: %v", err)
			}
			defer key.Destroy()

			before := fileDigest(t, path)
			slot, err := tc.add(t, v, key)
			if cbcRefusedInThisProcess(params.KeyslotCipher) {
				assertFIPSRefusal(t, tc.name+"("+params.KeyslotCipher+")", err)
				if fileDigest(t, path) != before {
					t.Fatalf("the refused %s wrote to the device", tc.name)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s failed: %v", tc.name, err)
			}
			assertKeyslotArea(t, path, strconv.Itoa(slot), "aes-cbc-essiv:sha256", 16)
			assertKeyslotArea(t, path, "0", "aes-xts-plain64", 64)
		})
	}
}

// TestAddKeyslotRefusesANonApprovedKeyslotAreaInFIPSMode pins that FIPS mode
// refuses a non-approved keyslot area on AddKeyslot before any write: an
// AES-CBC cipher, and AES-192-XTS (a 384-bit XTS key, outside SP 800-38E).
func TestAddKeyslotRefusesANonApprovedKeyslotAreaInFIPSMode(t *testing.T) {
	defer parallel(t)()
	for _, tc := range []struct {
		name, spec string
		bits       int
	}{
		{"cbc", "aes-cbc-essiv:sha256", 256},
		{"xts-384", "aes-xts-plain64", 384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := formatWithKeyslotArea(t, "keyslot-area-add-fips.img", "", 0)
			v, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
			if err != nil {
				t.Fatalf("Open failed: %v", err)
			}
			defer func() { _ = v.Close() }()
			v.sys.fipsMode = func() fips.Mode { return true }
			pass := newTestPassphrase(t)
			defer func() { _ = pass.Destroy() }()
			key, err := v.Unlock(context.Background(), pass)
			if err != nil {
				t.Fatalf("Unlock failed: %v", err)
			}
			defer key.Destroy()

			before := fileDigest(t, path)
			added := newPassphraseEnclave(t, "a refused keyslot credential")
			defer func() { _ = added.Destroy() }()
			_, err = v.AddKeyslot(context.Background(), key, added, KeyslotParams{
				KeyslotCipher:  tc.spec,
				KeyslotKeySize: tc.bits,
				KDF:            KDFParams{Type: KDFPBKDF2, IterTime: time.Millisecond},
			})
			if !errors.Is(err, ErrUnsupported) || !errors.Is(err, ErrFIPSNotApproved) {
				t.Fatalf("AddKeyslot(%s/%d) in FIPS mode = %v, want ErrUnsupported and ErrFIPSNotApproved", tc.spec, tc.bits, err)
			}
			if fileDigest(t, path) != before {
				t.Fatal("the refused AddKeyslot wrote to the device")
			}
		})
	}
}

// TestResolveKeyslotAreaKeySizeInFIPSMode pins the XTS area key sizes FIPS
// mode accepts: 256 and 512 bits explicitly, and a zero size that would follow
// a 384-bit volume key is 512 bits instead of AES-192-XTS.
func TestResolveKeyslotAreaKeySizeInFIPSMode(t *testing.T) {
	for _, tc := range []struct {
		name          string
		bits, vkBytes int
		fipsMode      bool
		want          int
	}{
		{"explicit 256", 256, 64, true, 32},
		{"explicit 512", 512, 32, true, 64},
		{"zero at a 256-bit volume key", 0, 32, true, 32},
		{"zero at a 384-bit volume key", 0, 48, true, 64},
		{"zero at a 384-bit volume key, not fips", 0, 48, false, 48},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveKeyslotArea("aes-xts-plain64", tc.bits, tc.vkBytes, fips.Mode(tc.fipsMode))
			if err != nil {
				t.Fatalf("resolveKeyslotArea = %v", err)
			}
			if got.keySize != tc.want {
				t.Fatalf("keySize = %d, want %d", got.keySize, tc.want)
			}
		})
	}
}

// TestMigrateToFIPSRewritesTheDigestAtTheRequestedHash pins the existing
// behavior the keyslot-parameters row documents: MigrateToFIPS rewrites a
// PBKDF2-SHA1 digest at the hash MigrateParams.KDF.Hash names.
func TestMigrateToFIPSRewritesTheDigestAtTheRequestedHash(t *testing.T) {
	defer parallel(t)()
	if fips140.Enabled() {
		assertMigrationRefusedUnderFIPS(t)
		return
	}

	prefix, _, _ := crashFixture(t, true)
	path := filepath.Join(t.TempDir(), "migrate-digest-hash.img")
	placeImage(t, path, prefix)

	v, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = v.Close() }()
	pass, err := enclave.NewMemoryCopy(migrationPassphrase)
	if err != nil {
		t.Fatalf("NewMemoryCopy failed: %v", err)
	}
	defer func() { _ = pass.Destroy() }()

	m, err := v.MigrateToFIPS(context.Background(), pass, MigrateParams{
		KDF: KDFParams{Type: KDFPBKDF2, Hash: crypto.SHA512, IterTime: 10 * time.Millisecond},
	})
	if err != nil {
		t.Fatalf("MigrateToFIPS failed: %v", err)
	}
	if len(m.MigratedDigests) == 0 {
		t.Fatal("MigrateToFIPS migrated no digest of a PBKDF2-SHA1 fixture")
	}
	_, metadata, err := readHeaderForTest(path)
	if err != nil {
		t.Fatalf("ReadHeader failed: %v", err)
	}
	for _, id := range m.MigratedDigests {
		d, ok := metadata.Digests[strconv.Itoa(id)]
		if !ok {
			t.Fatalf("migrated digest %d is not in the header", id)
		}
		if d.Type != "pbkdf2" || d.Hash != "sha512" {
			t.Errorf("digest %d = %s/%s, want pbkdf2/sha512", id, d.Type, d.Hash)
		}
	}

	key, err := v.Unlock(context.Background(), pass)
	if err != nil {
		t.Fatalf("Unlock after migration failed: %v", err)
	}
	key.Destroy()
}

func TestFormatRefusesABadKeyslotArea(t *testing.T) {
	defer parallel(t)()
	for _, tc := range []struct {
		name string
		spec string
		bits int
		fips bool
		want error
	}{
		{"unknown spec", unknownAreaSpec, 0, false, ErrUnsupported},
		{"cbc size", "aes-cbc-essiv:sha256", 512, false, ErrInvalidArgument},
		{"xts size", "aes-xts-plain64", 128, false, ErrInvalidArgument},
		{"partial byte", "aes-xts-plain64", 260, false, ErrInvalidArgument},
		{"cbc in fips mode", "aes-cbc-essiv:sha256", 256, true, ErrUnsupported},
		{"xts-384 in fips mode", "aes-xts-plain64", 384, true, ErrUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys := testVolumeSys()
			if tc.fips {
				sys.fipsMode = func() fips.Mode { return true }
			}
			want, fipsRefusal := tc.want, tc.fips
			if cbcRefusedInThisProcess(tc.spec) {
				// A FIPS-mode process refuses the CBC spec before its size.
				want, fipsRefusal = ErrUnsupported, true
			}
			path := newImage(t, "keyslot-area-refused.img")
			before := readAreaBytes(t, path, 0, goldenPrefixBytes)
			v, err := Open(context.Background(), path, withTestSys(sys))
			if err != nil {
				t.Fatalf("Open failed: %v", err)
			}
			defer func() { _ = v.Close() }()
			pass := newTestPassphrase(t)
			defer func() { _ = pass.Destroy() }()
			err = v.Format(context.Background(), pass, FormatParams{
				KeyslotCipher:  tc.spec,
				KeyslotKeySize: tc.bits,
				KDF:            KDFParams{Type: KDFPBKDF2, IterTime: time.Millisecond},
			})
			if !errors.Is(err, want) {
				t.Fatalf("Format(%s/%d) = %v, want %v", tc.spec, tc.bits, err, want)
			}
			if fipsRefusal && !errors.Is(err, ErrFIPSNotApproved) {
				t.Fatalf("Format(%s) in FIPS mode = %v, want ErrFIPSNotApproved too", tc.spec, err)
			}
			if !bytes.Equal(before, readAreaBytes(t, path, 0, goldenPrefixBytes)) {
				t.Fatal("the refused Format wrote to the device")
			}
		})
	}
}

func TestResolveKeyslotAreaDefaults(t *testing.T) {
	for _, tc := range []struct {
		spec           string
		bits, volBytes int
		wantSpec       string
		wantBytes      int
	}{
		{"", 0, 64, "aes-xts-plain64", 64},
		{"", 0, 32, "aes-xts-plain64", 32},
		{"", 0, 16, "aes-xts-plain64", 64},
		{"aes-cbc-essiv:sha256", 0, 64, "aes-cbc-essiv:sha256", 32},
		{"aes-xts-plain64", 384, 64, "aes-xts-plain64", 48},
	} {
		got, err := resolveKeyslotArea(tc.spec, tc.bits, tc.volBytes, false)
		if err != nil {
			t.Fatalf("resolveKeyslotArea(%q, %d, %d) failed: %v", tc.spec, tc.bits, tc.volBytes, err)
		}
		if got.spec != tc.wantSpec || got.keySize != tc.wantBytes {
			t.Errorf("resolveKeyslotArea(%q, %d, %d) = %s/%d, want %s/%d",
				tc.spec, tc.bits, tc.volBytes, got.spec, got.keySize, tc.wantSpec, tc.wantBytes)
		}
	}
}
