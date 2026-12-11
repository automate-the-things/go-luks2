// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package integrity

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/device"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/fips"
	"github.com/jeremyhahn/go-luks2/internal/header"
)

func TestSelectTable(t *testing.T) {
	tests := []struct {
		name                     string
		encryption, typ          string
		cipherKey                int
		wantCombination          Combination
		wantVolumeKey, wantIntKy int
		wantTag                  int
		wantApproved             bool
		wantCipher, wantArg      string
	}{
		{"default 32", "", "", 32, Default, 64, 32, 32, true,
			"capi:authenc(hmac(sha256),xts(aes))-plain64", "integrity:32:aead"},
		{"default 64", "aes-xts-plain64", "hmac(sha256)", 64, Default, 96, 32, 32, true,
			"capi:authenc(hmac(sha256),xts(aes))-plain64", "integrity:32:aead"},
		{"hmac-sha512 32", "aes-xts-plain64", "hmac(sha512)", 32, Combination{"aes-xts-plain64", "hmac(sha512)"}, 96, 64, 64, true,
			"capi:authenc(hmac(sha512),xts(aes))-plain64", "integrity:64:aead"},
		{"hmac-sha512 64", "", "hmac(sha512)", 64, Combination{"aes-xts-plain64", "hmac(sha512)"}, 128, 64, 64, true,
			"capi:authenc(hmac(sha512),xts(aes))-plain64", "integrity:64:aead"},
		{"aead", "aes-gcm-random", "aead", 32, Combination{"aes-gcm-random", "aead"}, 32, 0, 28, false,
			"capi:gcm(aes)-random", "integrity:28:aead"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := Select(tt.encryption, tt.typ, tt.cipherKey, fips.Mode(false))
			if err != nil {
				t.Fatalf("Select: %v", err)
			}
			if p.Combination() != tt.wantCombination {
				t.Errorf("Combination() = %+v, want %+v", p.Combination(), tt.wantCombination)
			}
			if p.VolumeKeyBytes() != tt.wantVolumeKey {
				t.Errorf("VolumeKeyBytes() = %d, want %d", p.VolumeKeyBytes(), tt.wantVolumeKey)
			}
			if c, i := p.KeyLayout(); c != tt.cipherKey || i != tt.wantIntKy {
				t.Errorf("KeyLayout() = %d, %d, want %d, %d", c, i, tt.cipherKey, tt.wantIntKy)
			}
			if p.TagBytes() != tt.wantTag || p.Approved() != tt.wantApproved {
				t.Errorf("TagBytes, Approved = %d, %v, want %d, %v", p.TagBytes(), p.Approved(), tt.wantTag, tt.wantApproved)
			}
			if p.DMCryptCipher() != tt.wantCipher || p.DMCryptIntegrityArg() != tt.wantArg {
				t.Errorf("dm-crypt = %q %q, want %q %q", p.DMCryptCipher(), p.DMCryptIntegrityArg(), tt.wantCipher, tt.wantArg)
			}
			if tt.wantApproved {
				if _, err := Select(tt.encryption, tt.typ, tt.cipherKey, fips.Mode(true)); err != nil {
					t.Errorf("Select in FIPS mode: %v", err)
				}
			}
		})
	}
}

func TestVolumeKeySizes(t *testing.T) {
	got := VolumeKeySizes()
	want := []int{32, 64, 96, 128}
	if len(got) != len(want) {
		t.Fatalf("VolumeKeySizes() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("VolumeKeySizes() = %v, want %v", got, want)
		}
	}
}

func TestSelectRefusals(t *testing.T) {
	tests := []struct {
		name            string
		encryption, typ string
		cipherKey       int
		fipsMode        bool
		want            error
		detail          string
	}{
		{"crc32c", "", "crc32c", 32, false, device.ErrUnsupported, "supported: aes-xts-plain64 with hmac(sha256)"},
		{"crc32", "", "crc32", 32, false, device.ErrUnsupported, "crc32"},
		{"xxhash64", "", "xxhash64", 32, false, device.ErrUnsupported, "xxhash64"},
		{"poly1305", "chacha20-random", "poly1305", 32, false, device.ErrUnsupported, "poly1305"},
		{"none", "", "none", 32, false, device.ErrUnsupported, "none"},
		{"hmac-sha1", "", "hmac(sha1)", 32, false, device.ErrUnsupported, "hmac(sha1)"},
		{"gcm with hmac", "aes-gcm-random", "", 32, false, device.ErrUnsupported, "aes-gcm-random with hmac(sha256)"},
		{"cbc", "aes-cbc-essiv:sha256", "", 32, false, device.ErrUnsupported, "aes-cbc-essiv"},
		{"xts 48-byte key", "", "", 48, false, device.ErrUnsupported, "48-byte cipher key"},
		{"gcm 16-byte key", "aes-gcm-random", "aead", 16, false, device.ErrUnsupported, "16-byte"},
		{"gcm in FIPS mode", "aes-gcm-random", "aead", 32, true, fips.ErrNotApproved, "SP 800-38D"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Select(tt.encryption, tt.typ, tt.cipherKey, fips.Mode(tt.fipsMode))
			if !errors.Is(err, tt.want) || !strings.Contains(err.Error(), tt.detail) {
				t.Errorf("Select = %v, want %v naming %q", err, tt.want, tt.detail)
			}
		})
	}
}

func segment(t *testing.T, encryption, integrity string) *header.Segment {
	t.Helper()
	in := `{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"` + encryption + `","sector_size":512`
	if integrity != "" {
		in += `,"integrity":` + integrity
	}
	in += "}"
	var s header.Segment
	if err := json.Unmarshal([]byte(in), &s); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	return &s
}

const (
	hmacSHA256 = `{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none"}`
	aead       = `{"type":"aead","journal_encryption":"none","journal_integrity":"none"}`
	// xtsPlain64 names the cipher in table rows whose name ends in "key",
	// where an inline literal reads to secret scanners as an API key.
	xtsPlain64 = "aes-xts-plain64"
)

func TestFromSegment(t *testing.T) {
	tests := []struct {
		name                 string
		encryption, integ    string
		volumeKey            int
		wantCipher, wantInty int
	}{
		// cryptsetup --integrity hmac-sha256 --key-size 256 and 512
		// (test/integration/interop/compatmatrix_test.go).
		{"cryptsetup 64-byte key", xtsPlain64, hmacSHA256, 64, 32, 32},
		{"cryptsetup 96-byte key", xtsPlain64, hmacSHA256, 96, 64, 32},
		{"key_size declared", "aes-xts-plain64",
			`{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none","key_size":32}`, 64, 32, 32},
		{"hmac-sha512", "aes-xts-plain64",
			`{"type":"hmac(sha512)","journal_encryption":"none","journal_integrity":"none"}`, 128, 64, 64},
		{"aead", "aes-gcm-random", aead, 32, 32, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := FromSegment(segment(t, tt.encryption, tt.integ), tt.volumeKey, fips.Mode(false))
			if err != nil {
				t.Fatalf("FromSegment: %v", err)
			}
			if c, i := p.KeyLayout(); c != tt.wantCipher || i != tt.wantInty {
				t.Errorf("KeyLayout() = %d+%d, want %d+%d", c, i, tt.wantCipher, tt.wantInty)
			}
			if p.VolumeKeyBytes() != tt.volumeKey {
				t.Errorf("VolumeKeyBytes() = %d, want %d", p.VolumeKeyBytes(), tt.volumeKey)
			}
		})
	}
}

func TestFromSegmentRefusals(t *testing.T) {
	tests := []struct {
		name      string
		seg       func(t *testing.T) *header.Segment
		volumeKey int
		fipsMode  bool
		want      error
		detail    string
	}{
		{"nil segment", func(*testing.T) *header.Segment { return nil }, 64, false, errs.ErrInvalidArgument, "no segment"},
		{"no integrity member", func(t *testing.T) *header.Segment { return segment(t, "aes-xts-plain64", "") },
			64, false, errs.ErrInvalidArgument, "no integrity"},
		{"malformed integrity", func(t *testing.T) *header.Segment { return segment(t, "aes-xts-plain64", `"hmac(sha256)"`) },
			64, false, errs.ErrInvalidHeader, "not an object"},
		{"journal_encryption", func(t *testing.T) *header.Segment {
			return segment(t, "aes-xts-plain64", `{"type":"hmac(sha256)","journal_encryption":"cbc(aes)","journal_integrity":"none"}`)
		}, 64, false, device.ErrUnsupported, "journal_encryption"},
		{"journal_integrity", func(t *testing.T) *header.Segment {
			return segment(t, "aes-xts-plain64", `{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"hmac(sha256)"}`)
		}, 64, false, device.ErrUnsupported, "journal_integrity"},
		{"unknown type", func(t *testing.T) *header.Segment {
			return segment(t, "aes-xts-plain64", `{"type":"crc32c","journal_encryption":"none","journal_integrity":"none"}`)
		}, 64, false, device.ErrUnsupported, "crc32c"},
		{"key_size contradicts the table", func(t *testing.T) *header.Segment {
			return segment(t, "aes-xts-plain64", `{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none","key_size":64}`)
		}, 96, false, device.ErrUnsupported, "key_size of 64"},
		{"volume key too short", func(t *testing.T) *header.Segment { return segment(t, "aes-xts-plain64", hmacSHA256) },
			32, false, device.ErrUnsupported, "32-byte volume key"},
		{"volume key odd size", func(t *testing.T) *header.Segment { return segment(t, "aes-xts-plain64", hmacSHA256) },
			80, false, device.ErrUnsupported, "80-byte volume key"},
		{"aead in FIPS mode", func(t *testing.T) *header.Segment { return segment(t, "aes-gcm-random", aead) },
			32, true, fips.ErrNotApproved, "SP 800-38D"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := FromSegment(tt.seg(t), tt.volumeKey, fips.Mode(tt.fipsMode))
			if !errors.Is(err, tt.want) || !strings.Contains(err.Error(), tt.detail) {
				t.Errorf("FromSegment = %v, want %v naming %q", err, tt.want, tt.detail)
			}
		})
	}
}

func TestFromSegmentFIPSApproved(t *testing.T) {
	p, err := FromSegment(segment(t, "aes-xts-plain64", hmacSHA256), 96, fips.Mode(true))
	if err != nil || !p.Approved() {
		t.Fatalf("FromSegment in FIPS mode = %+v, %v", p, err)
	}
}
