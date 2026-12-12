package luks2

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/internal/fips"
	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/internal/integrity"
)

// TestVolumeFormatWritesAnAuthenticatedSegment formats with Integrity as
// cryptsetup luksFormat --integrity writes it: the segment records the
// integrity type with no journal encryption or integrity, the volume key is
// the cipher key followed by the integrity key, and the dm-integrity
// superblock at the segment offset is zeroed so the kernel formats it.
func TestVolumeFormatWritesAnAuthenticatedSegment(t *testing.T) {
	for _, tt := range []struct {
		integrity, wantType string
		keyBits, wantKey    int
	}{
		{"hmac-sha256", "hmac(sha256)", 0, 96},
		{"hmac(sha256)", "hmac(sha256)", 256, 64},
		{"hmac-sha512", "hmac(sha512)", 512, 128},
	} {
		t.Run(tt.integrity, func(t *testing.T) {
			path := newImage(t, "volume-format-integrity.img")
			dataOffset := int64(header.HeaderDefaultSize)
			stale := bytes.Repeat([]byte{0xff}, integrity.SuperblockSize)
			writeAt(t, path, stale, dataOffset)

			v, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer func() { _ = v.Close() }()
			pass := newTestPassphrase(t)
			defer func() { _ = pass.Destroy() }()

			ctx := context.Background()
			if err := v.Format(ctx, pass, FormatParams{
				Integrity: tt.integrity, KeySize: tt.keyBits,
				KDF: KDFParams{Type: KDFPBKDF2, IterTime: 50 * time.Millisecond},
			}); err != nil {
				t.Fatalf("Format: %v", err)
			}

			_, metadata, err := readHeaderForTest(path)
			if err != nil {
				t.Fatalf("read header: %v", err)
			}
			segment := metadata.Segments["0"]
			got, ok := segment.Integrity()
			want := header.SegmentIntegrity{Type: tt.wantType, JournalEncryption: "none", JournalIntegrity: "none"}
			if !ok || got != want || segment.Encryption != "aes-xts-plain64" {
				t.Fatalf("segment = %s with integrity %+v (%v), want aes-xts-plain64 with %+v", segment.Encryption, got, ok, want)
			}
			if n := metadata.Keyslots["0"].KeySize; n != tt.wantKey {
				t.Errorf("keyslot key_size = %d, want %d", n, tt.wantKey)
			}
			if sb := readAreaBytes(t, path, dataOffset, integrity.SuperblockSize); !bytes.Equal(sb, make([]byte, integrity.SuperblockSize)) {
				t.Error("the dm-integrity superblock at the segment offset was not zeroed")
			}

			key, err := v.Unlock(ctx, pass)
			if err != nil {
				t.Fatalf("Unlock: %v", err)
			}
			defer key.Destroy()
			if key.Size() != tt.wantKey {
				t.Errorf("volume key = %d bytes, want %d", key.Size(), tt.wantKey)
			}
			// Volume.Target needs a block device; the segment's part of it
			// reads the image as is.
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			target := plainTarget()
			target.Offset = uint64(dataOffset)
			if err := authenticatedTarget(target, f, segment, key.Size(), fips.Mode(false)); err != nil {
				t.Fatalf("authenticatedTarget: %v", err)
			}
			if target.Integrity == nil || !target.Integrity.Unformatted ||
				!reflect.DeepEqual(target.Integrity.Features, integrity.FormatFeatures(target.SectorSize)) {
				t.Errorf("Target.Integrity = %+v, want the unformatted layer's format parameters", target.Integrity)
			}
		})
	}
}

// TestFormatParamsIntegrityRefusals refuses what cryptsetup does not write
// and what FIPS mode does not approve, before anything is touched.
func TestFormatParamsIntegrityRefusals(t *testing.T) {
	for name, tt := range map[string]struct {
		p    FormatParams
		fips bool
		want error
	}{
		"unknown integrity":      {FormatParams{Integrity: "hmac-md5"}, false, ErrUnsupported},
		"cbc cipher":             {FormatParams{Integrity: "hmac-sha256", Cipher: "aes-cbc-essiv:sha256"}, false, ErrUnsupported},
		"odd key size":           {FormatParams{Integrity: "hmac-sha256", KeySize: 100}, false, ErrInvalidArgument},
		"AES-192 in FIPS mode":   {FormatParams{Integrity: "hmac-sha256", KeySize: 384}, true, ErrFIPSNotApproved},
		"bad sector size":        {FormatParams{Integrity: "hmac-sha256", SectorSize: 1024}, false, ErrInvalidArgument},
		"keyslot cipher in FIPS": {FormatParams{Integrity: "hmac-sha256", KeyslotCipher: "aes-cbc-essiv:sha256", KDF: KDFParams{Type: KDFPBKDF2}}, true, ErrFIPSNotApproved},
	} {
		err := tt.p.validateWith(func() fips.Mode { return fips.Mode(tt.fips) })
		if !errors.Is(err, tt.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tt.want)
		}
	}
	for name, p := range map[string]FormatParams{
		"default":         {Integrity: "hmac-sha256"},
		"AES-128":         {Integrity: "hmac-sha256", KeySize: 256},
		"AES-192 no fips": {Integrity: "hmac-sha256", KeySize: 384},
	} {
		if err := p.validateWith(func() fips.Mode { return fips.Mode(false) }); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := (FormatParams{Integrity: "hmac-sha512", KDF: KDFParams{Type: KDFPBKDF2}}).validateWith(func() fips.Mode { return fips.Mode(true) }); err != nil {
		t.Errorf("AES-256-XTS with HMAC-SHA-512 in FIPS mode: %v", err)
	}
}

func writeAt(t *testing.T, path string, b []byte, off int64) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteAt(b, off); err != nil {
		t.Fatal(err)
	}
}
