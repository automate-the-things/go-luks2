package integrity

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/fips"
)

func TestForFormatDefaultIsXTSWithHMACSHA256(t *testing.T) {
	s, err := ForFormat("", 0, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if s.Encryption != "aes-xts-plain64" || s.Type != "hmac(sha256)" {
		t.Fatalf("default = %s/%s", s.Encryption, s.Type)
	}
	if s.VolumeKeyBytes() != 96 || s.TagBytes != 32 {
		t.Fatalf("default key %d bytes, tag %d bytes; want 96, 32", s.VolumeKeyBytes(), s.TagBytes)
	}
	if got := s.DMCipher(); got != "capi:authenc(hmac(sha256),xts(aes))-plain64" {
		t.Fatalf("DMCipher = %q", got)
	}
	if got := s.CryptFlag(); got != "integrity:32:aead" {
		t.Fatalf("CryptFlag = %q", got)
	}
}

func TestForFormatSelections(t *testing.T) {
	for _, tc := range []struct {
		enc, typ string
		bits     int
		key, tag int
	}{
		{"aes-xts-plain64", "hmac-sha256", 256, 64, 32},
		{"aes-xts-plain64", "hmac(sha512)", 512, 128, 64},
		{"aes-xts-plain64", "hmac-sha512", 256, 96, 64},
	} {
		s, err := ForFormat(tc.enc, tc.bits, tc.typ, true)
		if err != nil {
			t.Fatalf("%s/%d/%s: %v", tc.enc, tc.bits, tc.typ, err)
		}
		if s.VolumeKeyBytes() != tc.key || s.TagBytes != tc.tag {
			t.Fatalf("%s/%d/%s: key %d tag %d", tc.enc, tc.bits, tc.typ, s.VolumeKeyBytes(), s.TagBytes)
		}
	}
}

func TestForFormatRefusesUnsupported(t *testing.T) {
	for _, tc := range []struct {
		enc, typ string
		bits     int
	}{
		{"aes-gcm-random", "aead", 256},
		{"aes-cbc-essiv:sha256", "hmac(sha256)", 256},
		{"aes-xts-plain64", "hmac(sha1)", 512},
		{"aes-xts-plain64", "hmac(sha256)", 384},
		{"aes-xts-plain64", "hmac(sha256)", 511},
	} {
		if _, err := ForFormat(tc.enc, tc.bits, tc.typ, false); !errors.Is(err, errs.ErrInvalidArgument) {
			t.Fatalf("%s/%d/%s: err = %v, want ErrInvalidArgument", tc.enc, tc.bits, tc.typ, err)
		}
	}
}

func TestLookupDistinguishesSameKeyLength(t *testing.T) {
	// 96 bytes is both XTS-512+HMAC-SHA-256 and XTS-256+HMAC-SHA-512.
	a, err := Lookup("aes-xts-plain64", "hmac(sha256)", 96, true)
	if err != nil || a.CipherKeyBytes != 64 {
		t.Fatalf("sha256/96: %+v %v", a, err)
	}
	b, err := Lookup("aes-xts-plain64", "hmac(sha512)", 96, true)
	if err != nil || b.CipherKeyBytes != 32 {
		t.Fatalf("sha512/96: %+v %v", b, err)
	}
	if _, err := Lookup("aes-xts-plain64", "hmac(sha256)", 80, false); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("80-byte key: %v", err)
	}
}

func TestLookupFIPSRefusesNonApproved(t *testing.T) {
	saved := table
	t.Cleanup(func() { table = saved })
	table = append(append([]Spec{}, saved...), Spec{Encryption: "x-y-z", Type: "t", CipherKeyBytes: 1, IntegrityKeyBytes: 1, TagBytes: 1})
	if _, err := Lookup("x-y-z", "t", 2, fips.Mode(true)); !errors.Is(err, fips.ErrNotApproved) {
		t.Fatalf("FIPS: %v", err)
	}
	if _, err := Lookup("x-y-z", "t", 2, fips.Mode(false)); err != nil {
		t.Fatalf("non-FIPS: %v", err)
	}
}

func TestSplitKeyOrderIsCipherThenIntegrity(t *testing.T) {
	s, _ := ForFormat("", 0, "", false)
	key := make([]byte, 96)
	for i := range key {
		key[i] = byte(i)
	}
	c, m, err := s.SplitKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(c) != 64 || c[0] != 0 || len(m) != 32 || m[0] != 64 {
		t.Fatalf("split = %d/%d bytes, m[0]=%d", len(c), len(m), m[0])
	}
	if cap(c) != 64 {
		t.Fatalf("cipher key capacity %d reaches the integrity key", cap(c))
	}
	if _, _, err := s.SplitKey(key[:64]); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("short key: %v", err)
	}
}

func TestNormalizeTypeAndKeySizes(t *testing.T) {
	if NormalizeType("hmac-sha256") != "hmac(sha256)" || NormalizeType("hmac(sha256)") != "hmac(sha256)" || NormalizeType("hmac-") != "hmac-" {
		t.Fatal("NormalizeType")
	}
	for _, n := range []int{64, 96, 128} {
		if !IsVolumeKeySize(n) {
			t.Fatalf("IsVolumeKeySize(%d) = false", n)
		}
	}
	if IsVolumeKeySize(32) {
		t.Fatal("IsVolumeKeySize(32) = true")
	}
	if Supported() != "aes-xts-plain64 with hmac(sha256), aes-xts-plain64 with hmac(sha512)" {
		t.Fatalf("Supported = %q", Supported())
	}
}

func superblock(version uint8, tag uint16, sectors uint64, flags uint32, log2spb uint8) []byte {
	b := make([]byte, SuperblockSize)
	copy(b, "integrt")
	b[8] = version
	b[9] = 15
	binary.LittleEndian.PutUint16(b[10:], tag)
	binary.LittleEndian.PutUint32(b[12:], 8)
	binary.LittleEndian.PutUint64(b[16:], sectors)
	binary.LittleEndian.PutUint32(b[24:], flags)
	b[28] = log2spb
	return b
}

func TestParseSuperblock(t *testing.T) {
	sb, err := ParseSuperblock(superblock(5, 32, 4096, FlagFixedPadding, 3))
	if err != nil {
		t.Fatal(err)
	}
	if sb.TagSize != 32 || sb.ProvidedDataSectors != 4096 || sb.BlockSize() != 4096 || sb.JournalSections != 8 || sb.Log2InterleaveSectors != 15 {
		t.Fatalf("parsed %+v", sb)
	}
	s, _ := ForFormat("", 0, "", false)
	if err := sb.Check(s, 4096); err != nil {
		t.Fatal(err)
	}
	if err := sb.Check(s, 512); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("sector mismatch: %v", err)
	}
	s512, _ := ForFormat("", 0, "hmac(sha512)", false)
	if err := sb.Check(s512, 4096); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("tag mismatch: %v", err)
	}
}

func TestParseSuperblockRefusals(t *testing.T) {
	bad := superblock(5, 32, 4096, 0, 0)
	bad[0] = 'X'
	for name, b := range map[string][]byte{
		"magic":   bad,
		"version": superblock(7, 32, 4096, 0, 0),
		"v0":      superblock(0, 32, 4096, 0, 0),
		"tag":     superblock(5, 0, 4096, 0, 0),
		"size":    superblock(5, 32, 0, 0, 0),
		"block":   superblock(5, 32, 4096, 0, 4),
		"inline":  superblock(6, 32, 4096, FlagInline, 0),
	} {
		if _, err := ParseSuperblock(b); !errors.Is(err, errs.ErrInvalidHeader) {
			t.Fatalf("%s: err = %v, want ErrInvalidHeader", name, err)
		}
	}
	if _, err := ParseSuperblock(make([]byte, 10)); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("short: %v", err)
	}
	if !IsZero(make([]byte, SuperblockSize)) || IsZero(bad) {
		t.Fatal("IsZero")
	}
}
