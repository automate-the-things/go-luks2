// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/fips"
	"github.com/jeremyhahn/go-luks2/internal/header"
)

// integrityMetadata is a one-segment header whose segment carries integrity
// (nil for none) under encryption, opened by one keyslot of keyBytes.
func integrityMetadata(t *testing.T, encryption, integrity string, keyBytes int) *header.Metadata {
	t.Helper()
	in := `{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"` + encryption + `","sector_size":512`
	if integrity != "" {
		in += `,"integrity":` + integrity
	}
	var seg header.Segment
	if err := json.Unmarshal([]byte(in+"}"), &seg); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	return &header.Metadata{
		Keyslots: map[string]*header.Keyslot{"0": {Type: "luks2", KeySize: keyBytes}},
		Segments: map[string]*header.Segment{"0": &seg},
		Digests:  map[string]*header.Digest{"0": {Type: "pbkdf2", Keyslots: []string{"0"}, Segments: []string{"0"}}},
	}
}

// requireKindOnce checks that err is an *Error of the given kind whose text
// says the kind once, both bare and with the operation and path of a Volume
// method in front.
func requireKindOnce(t *testing.T, err, kind error) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Kind != kind {
		t.Fatalf("%v is not an *Error of kind %v", err, kind)
	}
	text := strings.TrimPrefix(kind.Error(), "luks2: ")
	if n := strings.Count(err.Error(), text); n != 1 {
		t.Errorf("%q says its kind %d times, want once", err, n)
	}
	msg := errAt("Volume.Unlock", "/dev/x", err).Error()
	if n := strings.Count(msg, text); n != 1 {
		t.Errorf("%q says its kind %d times, want once", msg, n)
	}
}

// TestActivationSegmentAdmitsSupportedIntegrity: what cryptsetup
// --integrity hmac-sha256 writes is admitted (64- and 96-byte keys), in
// FIPS mode too; every combination FromSegment refuses stays refused, and
// aes-gcm-random/aead is refused as not approved in FIPS mode.
func TestActivationSegmentAdmitsSupportedIntegrity(t *testing.T) {
	const hmac256 = `{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none"}`
	const aead = `{"type":"aead","journal_encryption":"none","journal_integrity":"none"}`
	tests := []struct {
		name       string
		encryption string
		integrity  string
		keyBytes   int
		fipsMode   bool
		want       error // nil: admitted
	}{
		{"plain segment", "aes-xts-plain64", "", 64, true, nil},
		{"hmac-sha256 64-byte key", DefaultCipher, hmac256, 64, false, nil},
		{"hmac-sha256 96-byte key", DefaultCipher, hmac256, 96, false, nil},
		{"hmac-sha256 in FIPS mode", "aes-xts-plain64", hmac256, 96, true, nil},
		{"aead", "aes-gcm-random", aead, 32, false, nil},
		{"aead in FIPS mode", "aes-gcm-random", aead, 32, true, ErrFIPSNotApproved},
		{"journal encryption", "aes-xts-plain64", `{"type":"hmac(sha256)","journal_encryption":"cbc(aes)","journal_integrity":"none"}`, 64, false, ErrUnsupported},
		{"journal integrity", "aes-xts-plain64", `{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"hmac(sha256)"}`, 64, false, ErrUnsupported},
		{"unknown type", "aes-xts-plain64", `{"type":"crc32c","journal_encryption":"none","journal_integrity":"none"}`, 64, false, ErrUnsupported},
		{"key size mismatch", DefaultCipher, hmac256, 80, false, ErrUnsupported},
		{"no keyslot records a size", DefaultCipher, hmac256, 0, false, ErrUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			metadata := integrityMetadata(t, tt.encryption, tt.integrity, tt.keyBytes)
			id, seg, err := activationSegmentWithFIPS(metadata, func() fips.Mode { return fips.Mode(tt.fipsMode) })
			if tt.want == nil {
				if err != nil || id != "0" || seg == nil {
					t.Fatalf("activationSegment = %q, %v, %v; want segment 0", id, seg, err)
				}
				return
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("activationSegment = %v, want %v", err, tt.want)
			}
			requireKindOnce(t, err, tt.want)
		})
	}
}

// TestSegmentTargetIntegrity: the Target parameters follow the key size,
// and a key the combination does not take is refused before any mapping.
func TestSegmentTargetIntegrity(t *testing.T) {
	const hmac256 = `{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none"}`
	plain := integrityMetadata(t, "aes-xts-plain64", "", 64).Segments["0"]
	if got, err := segmentTargetIntegrity(plain, 64, fips.Mode(false)); got != nil || err != nil {
		t.Fatalf("plain segment = %+v, %v; want nil, nil", got, err)
	}
	seg := integrityMetadata(t, "aes-xts-plain64", hmac256, 96).Segments["0"]
	got, err := segmentTargetIntegrity(seg, 96, fips.Mode(true))
	if err != nil {
		t.Fatalf("segmentTargetIntegrity: %v", err)
	}
	want := TargetIntegrity{TagBytes: 32, Cipher: "capi:authenc(hmac(sha256),xts(aes))-plain64", Arg: "integrity:32:aead"}
	if *got != want {
		t.Fatalf("segmentTargetIntegrity = %+v, want %+v", *got, want)
	}
	_, err = segmentTargetIntegrity(seg, 48, fips.Mode(false))
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("a 48-byte key = %v, want ErrUnsupported", err)
	}
	requireKindOnce(t, err, ErrUnsupported)
}

func TestSafeInt64ToUint64(t *testing.T) {
	tests := []struct {
		name    string
		input   int64
		want    uint64
		wantErr bool
	}{
		{"zero", 0, 0, false},
		{"positive", 100, 100, false},
		{"max int64", 1<<63 - 1, 1<<63 - 1, false},
		{"negative one", -1, 0, true},
		{"very negative", -1000000, 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := safeInt64ToUint64(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("SafeInt64ToUint64() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("SafeInt64ToUint64() = %v, want %v", got, tt.want)
			}
		})
	}
}
