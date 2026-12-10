//go:build !integration

package luks2

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/internal/fips"
)

// unknownAreaSpec is a cipher specification the keyslot area does not support.
const unknownAreaSpec = "serpent-xts-plain64"

// formatWithKeyslotArea formats a fresh image with the given keyslot-area
// parameters, then reopens it and unlocks it with the passphrase.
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
	info, err := v.AddKeyslot(context.Background(), key, added, KeyslotParams{
		KeyslotCipher:  "aes-cbc-essiv:sha256",
		KeyslotKeySize: 128,
		KDF:            KDFParams{Type: KDFPBKDF2, IterTime: time.Millisecond},
	})
	if err != nil {
		t.Fatalf("AddKeyslot failed: %v", err)
	}
	recovered, err := v.UnlockKeyslot(context.Background(), info.ID, added)
	if err != nil {
		t.Fatalf("UnlockKeyslot on the added slot failed: %v", err)
	}
	recovered.Destroy()
	assertKeyslotArea(t, path, "1", "aes-cbc-essiv:sha256", 16)
	assertKeyslotArea(t, path, "0", "aes-xts-plain64", 64)

	if _, err := v.AddKeyslot(context.Background(), key, added, KeyslotParams{
		KeyslotCipher: unknownAreaSpec,
		KDF:           KDFParams{Type: KDFPBKDF2, IterTime: time.Millisecond},
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("AddKeyslot with an unknown keyslot cipher = %v, want ErrUnsupported", err)
	}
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys := testVolumeSys()
			if tc.fips {
				sys.fipsMode = func() fips.Mode { return true }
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
			if !errors.Is(err, tc.want) {
				t.Fatalf("Format(%s/%d) = %v, want %v", tc.spec, tc.bits, err, tc.want)
			}
			if tc.fips && !errors.Is(err, ErrFIPSNotApproved) {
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
