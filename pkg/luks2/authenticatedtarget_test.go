package luks2

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/fips"
	"github.com/jeremyhahn/go-luks2/internal/header"
)

const authSegmentOffset = 16 << 20

// authenticatedDevice is a device image with a dm-integrity superblock at the
// segment offset, as the kernel writes it under cryptsetup luksFormat
// --integrity hmac-sha256.
func authenticatedDevice(tag uint16, providedSectors uint64, flags uint32, log2Sectors uint8) *bytes.Reader {
	b := make([]byte, authSegmentOffset+4096)
	sb := b[authSegmentOffset:]
	copy(sb, "integrt\x00")
	sb[8] = 5
	binary.LittleEndian.PutUint16(sb[10:], tag)
	binary.LittleEndian.PutUint64(sb[16:], providedSectors)
	binary.LittleEndian.PutUint32(sb[24:], flags)
	sb[28] = log2Sectors
	return bytes.NewReader(b)
}

func authenticatedSegment(t *testing.T, integrity string) *header.Segment {
	t.Helper()
	raw := `{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096`
	if integrity != "" {
		raw += `,"integrity":` + integrity
	}
	var s header.Segment
	if err := json.Unmarshal([]byte(raw+"}"), &s); err != nil {
		t.Fatal(err)
	}
	return &s
}

func plainTarget() *Target {
	return &Target{Major: 8, Minor: 16, Offset: authSegmentOffset, Length: 1 << 30, Cipher: "aes-xts-plain64",
		KeySize: 768, SectorSize: 4096, Flags: []string{"allow_discards"}}
}

const cryptsetupIntegrity = `{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none"}`

// TestAuthenticatedTarget: an authenticated segment maps as cryptsetup maps
// it -- dm-crypt's authenc cipher with integrity:32:aead over a dm-integrity
// device whose provided size, tag size and block size come from the
// superblock.
func TestAuthenticatedTarget(t *testing.T) {
	target := plainTarget()
	dev := authenticatedDevice(32, 2048, 0x8, 3)
	if err := authenticatedTarget(target, dev, authenticatedSegment(t, cryptsetupIntegrity), 96, fips.Mode(true)); err != nil {
		t.Fatal(err)
	}
	want := &Target{Major: 8, Minor: 16, Offset: authSegmentOffset, Length: 2048 * 512,
		Cipher: "capi:authenc(hmac(sha256),xts(aes))-plain64", KeySize: 768, SectorSize: 4096,
		Flags: []string{"allow_discards", "integrity:32:aead"},
		Integrity: &IntegrityTarget{Type: "hmac(sha256)", TagSize: 32,
			Features: []string{"block_size:4096", "fix_padding", "allow_discards"}}}
	if !reflect.DeepEqual(target, want) {
		t.Fatalf("authenticatedTarget =\n%+v %+v\nwant\n%+v %+v", target, target.Integrity, want, want.Integrity)
	}
}

func TestAuthenticatedTargetLeavesAPlainSegment(t *testing.T) {
	target := plainTarget()
	if err := authenticatedTarget(target, bytes.NewReader(nil), authenticatedSegment(t, ""), 64, fips.Mode(true)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(target, plainTarget()) {
		t.Fatalf("a plain segment's target changed: %+v", target)
	}
}

func TestAuthenticatedTargetRefusals(t *testing.T) {
	for name, tt := range map[string]struct {
		integrity string
		keySize   int
		dev       *bytes.Reader
		fips      bool
		kind      error
	}{
		"AES-192 in FIPS mode":  {cryptsetupIntegrity, 80, authenticatedDevice(32, 2048, 0, 3), true, nil},
		"journal encryption":    {`{"type":"hmac(sha256)","journal_encryption":"cbc(aes)","journal_integrity":"none"}`, 96, authenticatedDevice(32, 2048, 0, 3), false, ErrUnsupported},
		"no superblock":         {cryptsetupIntegrity, 96, bytes.NewReader(append(make([]byte, authSegmentOffset), bytes.Repeat([]byte{1}, 4096)...)), false, errs.ErrInvalidHeader},
		"device too short":      {cryptsetupIntegrity, 96, bytes.NewReader(make([]byte, 100)), false, errs.ErrIO},
		"wrong tag size":        {cryptsetupIntegrity, 96, authenticatedDevice(64, 2048, 0, 3), false, errs.ErrInvalidHeader},
		"wrong block size":      {cryptsetupIntegrity, 96, authenticatedDevice(32, 2048, 0, 0), false, errs.ErrInvalidHeader},
		"provides past segment": {cryptsetupIntegrity, 96, authenticatedDevice(32, 1<<22, 0, 3), false, errs.ErrInvalidHeader},
		"key not cipher+hmac":   {cryptsetupIntegrity, 104, authenticatedDevice(32, 2048, 0, 3), false, errs.ErrInvalidHeader},
	} {
		err := authenticatedTarget(plainTarget(), tt.dev, authenticatedSegment(t, tt.integrity), tt.keySize, fips.Mode(tt.fips))
		want := tt.kind
		if want == nil {
			want = fips.ErrNotApproved
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", name, err, want)
		}
	}
	// AES-192-XTS with HMAC-SHA-256 maps outside FIPS mode.
	target := plainTarget()
	if err := authenticatedTarget(target, authenticatedDevice(32, 2048, 0, 3), authenticatedSegment(t, cryptsetupIntegrity), 80, fips.Mode(false)); err != nil || target.Integrity == nil {
		t.Errorf("80-byte key outside FIPS mode: %v", err)
	}
}
