package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/areacipher"
	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// unsupportedXTS is an XTS spec the keyslot area does not offer.
const unsupportedXTS = "serpent-xts-plain64"

// assertCLIKeyslotArea fails the test unless keyslot slot of the volume at
// path has the area cipher spec and key size keyBytes.
func assertCLIKeyslotArea(t *testing.T, path, slot, spec string, keyBytes int) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open the image: %v", err)
	}
	defer func() { _ = f.Close() }()
	_, metadata, err := header.ReadHeaderCopyFrom(f, 0)
	if err != nil {
		t.Fatalf("ReadHeaderCopyFrom: %v", err)
	}
	ks, ok := metadata.Keyslots[slot]
	if !ok || ks == nil {
		t.Fatalf("keyslot %s is absent", slot)
	}
	if ks.Area.Encryption != spec || ks.Area.KeySize != keyBytes {
		t.Fatalf("keyslot %s area = %s/%d bytes, want %s/%d", slot, ks.Area.Encryption, ks.Area.KeySize, spec, keyBytes)
	}
}

func TestKeyslotCipherFlagsResolve(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantSpec string
		wantBits int
		wantErr  bool
	}{
		{name: "none given", args: nil},
		{name: "cbc", args: []string{"--keyslot-cipher", "aes-cbc-essiv:sha256"}, wantSpec: "aes-cbc-essiv:sha256"},
		{name: "xts 256", args: []string{"--keyslot-cipher", areacipher.WriteSpec, "--keyslot-key-size", "256"}, wantSpec: areacipher.WriteSpec, wantBits: 256},
		{name: "unknown cipher", args: []string{"--keyslot-cipher", unsupportedXTS}, wantErr: true},
		{name: "empty cipher", args: []string{"--keyslot-cipher", ""}, wantErr: true},
		{name: "zero size", args: []string{"--keyslot-key-size", "0"}, wantErr: true},
		{name: "size not bytes", args: []string{"--keyslot-key-size", "250"}, wantErr: true},
		{name: "size not a number", args: []string{"--keyslot-key-size", "big"}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFlags("create")
			opts := declareKeyslotCipherFlags(f)
			if _, err := f.parse(tc.args); err != nil {
				t.Fatalf("parse: %v", err)
			}
			spec, bits, err := opts.resolve()
			if tc.wantErr {
				var ue *UsageError
				if !asUsageError(err, &ue) {
					t.Fatalf("resolve(%v): want a UsageError, got %v", tc.args, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolve(%v): %v", tc.args, err)
			}
			if spec != tc.wantSpec || bits != tc.wantBits {
				t.Fatalf("resolve(%v) = %q/%d, want %q/%d", tc.args, spec, bits, tc.wantSpec, tc.wantBits)
			}
		})
	}
}

// An unsupported --keyslot-cipher stops create before the path is touched.
func TestRunCreateRefusesAnUnknownKeyslotCipherFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "never.img")
	e, _, _, _, _ := newTestEnv(bytes.NewBufferString(""))
	err := runCreate(context.Background(), e, []string{"--keyslot-cipher", "twofish-xts-plain64", path, "16M"})
	var ue *UsageError
	if !asUsageError(err, &ue) {
		t.Fatalf("runCreate --keyslot-cipher twofish-xts-plain64: want a UsageError, got %v", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("the refused create left %s behind (stat: %v)", path, statErr)
	}
}

func TestCreateBlockDeviceWritesTheKeyslotCipher(t *testing.T) {
	path := filepath.Join(t.TempDir(), "block.img")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := f.Truncate(testVolumeImageSize); err != nil {
		t.Fatalf("Truncate: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	e, _, _, _, _ := newTestEnv(bytes.NewBufferString("YES\n" + testPassphrase + "\n"))
	params := luks2.FormatParams{KDF: fastKDF, KeyslotCipher: areacipher.WriteSpec, KeyslotKeySize: 256}
	if err := createBlockDevice(context.Background(), e, path, keySource{}, params, fastTestKDFLabel, false, false); err != nil {
		t.Fatalf("createBlockDevice: %v", err)
	}
	assertCLIKeyslotArea(t, path, "0", "aes-xts-plain64", 32)
}

func TestRunAddKeyWritesTheKeyslotCipher(t *testing.T) {
	path := newTestVolumeImage(t, "addkey-cbc.img")
	e, _, _, _, _ := newTestEnv(bytes.NewBufferString(testPassphrase + "\nsecond-pass\n"))

	args := []string{"--keyslot-cipher", "aes-cbc-essiv:sha256", "--keyslot-key-size", "256", "--slot", "1", path}
	err := runAddKey(context.Background(), e, args)
	if fipsProcess {
		if !errors.Is(err, luks2.ErrFIPSNotApproved) {
			t.Fatalf("runAddKey --keyslot-cipher aes-cbc-essiv:sha256 in FIPS mode: want ErrFIPSNotApproved, got %v", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("runAddKey --keyslot-cipher aes-cbc-essiv:sha256: %v", err)
	}
	assertCLIKeyslotArea(t, path, "1", "aes-cbc-essiv:sha256", 32)

	e2, _, _, _, _ := newTestEnv(bytes.NewBufferString("second-pass\n"))
	if err := runTestKey(context.Background(), e2, []string{path}); err != nil {
		t.Fatalf("runTestKey with the new passphrase: %v", err)
	}
}

// An unsupported --keyslot-cipher stops addkey before any passphrase is read.
func TestRunAddKeyRefusesAnUnknownKeyslotCipherFirst(t *testing.T) {
	path := newTestVolumeImage(t, "addkey-bad-cipher.img")
	e, _, _, _, _ := newTestEnv(bytes.NewBufferString(""))
	err := runAddKey(context.Background(), e, []string{"--keyslot-cipher", "aes-ecb", path})
	var ue *UsageError
	if !asUsageError(err, &ue) {
		t.Fatalf("runAddKey --keyslot-cipher aes-ecb: want a UsageError, got %v", err)
	}
}
