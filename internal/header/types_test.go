// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package header

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/errs"
)

func TestSegmentUnknownMemberHelpers(t *testing.T) {
	s := &Segment{}
	if s.HasIntegrity() {
		t.Fatal("a fresh segment has no integrity member")
	}
	s.SetUnknownMember("integrity", json.RawMessage(`{"type":"hmac(sha256)"}`))
	if !s.HasIntegrity() {
		t.Fatal("SetUnknownMember(\"integrity\", ...) did not register")
	}
	s.ClearUnknownMembers()
	if s.HasIntegrity() {
		t.Fatal("ClearUnknownMembers left the integrity member in place")
	}
}

// TestSegmentIntegrityKeySize is LUKS2 On-Disk Format 1.1.4's
// integrity.key_size [integer,optional]: read when present, absent when not,
// and the segment re-encodes byte for byte either way.
func TestSegmentIntegrityKeySize(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    int64
		present bool
	}{
		{"declared", `{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,` +
			`"integrity":{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none","key_size":32}}`, 32, true},
		{"absent", `{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,` +
			`"integrity":{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none"}}`, 0, false},
		{"no integrity", `{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096}`, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s Segment
			if err := json.Unmarshal([]byte(tt.in), &s); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			got, present := s.IntegrityKeySize()
			if got != tt.want || present != tt.present {
				t.Errorf("IntegrityKeySize() = %d, %v, want %d, %v", got, present, tt.want, tt.present)
			}
			out, err := MarshalCanonicalJSON(&s)
			if err != nil {
				t.Fatalf("MarshalCanonicalJSON: %v", err)
			}
			if string(out) != tt.in {
				t.Errorf("the segment did not round-trip byte for byte\n got: %s\nwant: %s", out, tt.in)
			}
		})
	}
}

// cryptsetupIntegritySegment is the data segment cryptsetup 2.7.5 writes for
// luksFormat --integrity hmac-sha256, in this package's member order.
const cryptsetupIntegritySegment = `{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":512,` +
	`"integrity":{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none"}}`

func TestSegmentIntegrityView(t *testing.T) {
	keySized := `{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,` +
		`"integrity":{"type":"hmac(sha512)","journal_encryption":"none","journal_integrity":"none","key_size":64}}`
	tests := []struct {
		name    string
		in      string
		want    SegmentIntegrity
		keySize int64
	}{
		{"cryptsetup hmac-sha256", cryptsetupIntegritySegment,
			SegmentIntegrity{Type: "hmac(sha256)", JournalEncryption: "none", JournalIntegrity: "none"}, -1},
		{"key_size declared", keySized,
			SegmentIntegrity{Type: "hmac(sha512)", JournalEncryption: "none", JournalIntegrity: "none"}, 64},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s Segment
			if err := json.Unmarshal([]byte(tt.in), &s); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			got, ok, err := s.Integrity()
			if err != nil || !ok {
				t.Fatalf("Integrity() = %+v, %v, %v", got, ok, err)
			}
			if got.Type != tt.want.Type || got.JournalEncryption != tt.want.JournalEncryption || got.JournalIntegrity != tt.want.JournalIntegrity {
				t.Errorf("Integrity() = %+v, want %+v", got, tt.want)
			}
			switch {
			case tt.keySize < 0 && got.KeySize != nil:
				t.Errorf("KeySize = %d, want nil", *got.KeySize)
			case tt.keySize >= 0 && (got.KeySize == nil || *got.KeySize != tt.keySize):
				t.Errorf("KeySize = %v, want %d", got.KeySize, tt.keySize)
			}
			out, err := MarshalCanonicalJSON(&s)
			if err != nil {
				t.Fatalf("MarshalCanonicalJSON: %v", err)
			}
			if string(out) != tt.in {
				t.Errorf("the segment did not round-trip byte for byte\n got: %s\nwant: %s", out, tt.in)
			}

			// SetIntegrity from the view rebuilds the same bytes.
			var built Segment
			if err := json.Unmarshal([]byte(tt.in), &built); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			built.ClearUnknownMembers()
			built.SetIntegrity(got)
			out, err = MarshalCanonicalJSON(&built)
			if err != nil {
				t.Fatalf("MarshalCanonicalJSON: %v", err)
			}
			if string(out) != tt.in {
				t.Errorf("SetIntegrity did not write cryptsetup's object\n got: %s\nwant: %s", out, tt.in)
			}
		})
	}
}

func TestSegmentSetIntegrityLiteral(t *testing.T) {
	var s Segment
	s.SetIntegrity(SegmentIntegrity{Type: "hmac(sha256)", JournalEncryption: "none", JournalIntegrity: "none"})
	const want = `{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none"}`
	if got := string(s.unknown["integrity"]); got != want {
		t.Errorf("SetIntegrity wrote %s, want %s", got, want)
	}
	size := int64(32)
	s.SetIntegrity(SegmentIntegrity{Type: "hmac(sha256)", JournalEncryption: "none", JournalIntegrity: "none", KeySize: &size})
	const wantSized = `{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none","key_size":32}`
	if got := string(s.unknown["integrity"]); got != wantSized {
		t.Errorf("SetIntegrity wrote %s, want %s", got, wantSized)
	}
}

func TestSegmentIntegrityMalformed(t *testing.T) {
	tests := []struct{ name, raw, wantErr string }{
		{"not an object", `"hmac(sha256)"`, "not an object"},
		{"null", `null`, "not an object"},
		{"missing journal_integrity", `{"type":"hmac(sha256)","journal_encryption":"none"}`, "journal_integrity"},
		{"empty type", `{"type":"","journal_encryption":"none","journal_integrity":"none"}`, "declare type"},
		{"key_size a string", `{"type":"aead","journal_encryption":"none","journal_integrity":"none","key_size":"32"}`, "integer key_size"},
		{"key_size a fraction", `{"type":"aead","journal_encryption":"none","journal_integrity":"none","key_size":32.5}`, "integer key_size"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s Segment
			s.SetUnknownMember("integrity", json.RawMessage(tt.raw))
			_, ok, err := s.Integrity()
			if !ok || !errors.Is(err, errs.ErrInvalidHeader) || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Integrity() ok=%v err=%v, want ErrInvalidHeader naming %q", ok, err, tt.wantErr)
			}
			if size, present := s.IntegrityKeySize(); present || size != 0 {
				t.Errorf("IntegrityKeySize() = %d, %v on a malformed object", size, present)
			}
		})
	}
	var none Segment
	if _, ok, err := none.Integrity(); ok || err != nil {
		t.Errorf("Integrity() on a segment without one = %v, %v", ok, err)
	}
}

func TestCheckRequirementsImplementedIsNilSafe(t *testing.T) {
	var m *Metadata
	if err := m.CheckRequirementsImplemented(); err != nil {
		t.Errorf("nil Metadata: got %v, want nil", err)
	}
	m = &Metadata{}
	if err := m.CheckRequirementsImplemented(); err != nil {
		t.Errorf("no Config: got %v, want nil", err)
	}
	m.Config = &Config{}
	if err := m.CheckRequirementsImplemented(); err != nil {
		t.Errorf("no Requirements: got %v, want nil", err)
	}
}

func TestAntiForensicRoundTripsUnknownMembers(t *testing.T) {
	data := []byte(`{"type":"luks1","stripes":4000,"hash":"sha256","future_field":"kept"}`)
	var af AntiForensic
	if err := json.Unmarshal(data, &af); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	out, err := json.Marshal(af)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var roundTripped map[string]any
	if err := json.Unmarshal(out, &roundTripped); err != nil {
		t.Fatalf("re-decode: %v", err)
	}
	if roundTripped["future_field"] != "kept" {
		t.Errorf("round trip lost future_field: %s", out)
	}
}

func TestKDFRoundTripsUnknownMembers(t *testing.T) {
	data := []byte(`{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"c2FsdA==","future_field":"kept"}`)
	var k KDF
	if err := json.Unmarshal(data, &k); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	out, err := json.Marshal(k)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var roundTripped map[string]any
	if err := json.Unmarshal(out, &roundTripped); err != nil {
		t.Fatalf("re-decode: %v", err)
	}
	if roundTripped["future_field"] != "kept" {
		t.Errorf("round trip lost future_field: %s", out)
	}
}

func TestMetadataJSONError(t *testing.T) {
	cause := errors.New("boom")
	e := &MetadataJSONError{Object: metadataObjectKDF, Op: metadataJSONDecode, Member: "salt", Err: cause}
	if !strings.Contains(e.Error(), "kdf") || !strings.Contains(e.Error(), "salt") {
		t.Errorf("Error() = %q", e.Error())
	}
	if !errors.Is(e, ErrMetadataJSON) {
		t.Error("does not match ErrMetadataJSON")
	}
	if !errors.Is(e, cause) {
		t.Error("Unwrap does not reach the cause")
	}

	noMember := &MetadataJSONError{Object: metadataObjectKDF, Op: metadataJSONEncode, Err: cause}
	if strings.Contains(noMember.Error(), "member") {
		t.Errorf("Error() with no Member = %q", noMember.Error())
	}
}
