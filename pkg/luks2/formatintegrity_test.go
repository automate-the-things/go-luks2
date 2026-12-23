// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/internal/fips"
	"github.com/jeremyhahn/go-luks2/internal/integrity"
	"github.com/jeremyhahn/go-luks2/internal/secret"
)

// withDataFormatter registers f as the integrity data formatter for the
// test and restores the previous one after it.
func withDataFormatter(t *testing.T, f integrity.DataFormatter) {
	t.Helper()
	prev := integrity.SetDataFormatter(f)
	t.Cleanup(func() { integrity.SetDataFormatter(prev) })
}

func TestFormatParamsIntegrityValidation(t *testing.T) {
	withDataFormatter(t, func(context.Context, any, any) error { return nil })
	off := func() fips.Mode { return false }
	forced := forceFIPSPolicy(t)

	const serpent = "serpent-xts-plain64" // no supported area cipher
	tests := []struct {
		name      string
		p         FormatParams
		wantOff   error
		wantForce error
	}{
		{"hmac-sha256 default key", FormatParams{Integrity: "hmac(sha256)"}, nil, nil},
		{"hmac-sha256 256-bit key", FormatParams{Integrity: "hmac(sha256)", KeySize: 256}, nil, nil},
		{"hmac-sha256 512-bit key", FormatParams{Integrity: "hmac(sha256)", KeySize: 512}, nil, nil},
		{"hmac-sha512", FormatParams{Integrity: "hmac(sha512)"}, nil, nil},
		{"aead over gcm", FormatParams{Cipher: "aes-gcm-random", Integrity: "aead", KeySize: 256}, nil, ErrFIPSNotApproved},
		{"aead over gcm default key", FormatParams{Cipher: "aes-gcm-random", Integrity: "aead"}, nil, ErrFIPSNotApproved},
		{"aead over xts", FormatParams{Integrity: "aead"}, ErrUnsupported, ErrUnsupported},
		{"unknown type", FormatParams{Integrity: "hmac(md5)"}, ErrUnsupported, ErrUnsupported},
		{"cbc cipher", FormatParams{Cipher: "aes-cbc-essiv:sha256", Integrity: "hmac(sha256)", KeySize: 256}, ErrUnsupported, ErrUnsupported},
		{"bad key size", FormatParams{Integrity: "hmac(sha256)", KeySize: 384}, ErrInvalidArgument, ErrInvalidArgument},
		{"label still checked", FormatParams{Integrity: "hmac(sha256)", Label: strings.Repeat("x", 100)}, ErrInvalidArgument, ErrInvalidArgument},
		{"keyslot cipher still checked", FormatParams{Integrity: "hmac(sha256)", KeyslotCipher: serpent}, ErrUnsupported, ErrUnsupported},
		{"keyslot cbc refused in fips", FormatParams{Integrity: "hmac(sha256)", KeyslotCipher: "aes-cbc-essiv:sha256"}, nil, ErrUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.p.validateWith(off); !errIs(err, tt.wantOff) {
				t.Errorf("validateWith(non-FIPS) = %v, want %v", err, tt.wantOff)
			}
			if err := tt.p.validateWith(forced); !errIs(err, tt.wantForce) {
				t.Errorf("validateWith(FIPS) = %v, want %v", err, tt.wantForce)
			}
		})
	}
}

func errIs(err, want error) bool {
	if want == nil {
		return err == nil
	}
	return errors.Is(err, want)
}

func TestFormatParamsIntegrityNeedsARegisteredFormatter(t *testing.T) {
	withDataFormatter(t, nil)
	err := FormatParams{Integrity: "hmac(sha256)"}.validateWith(func() fips.Mode { return false })
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("validateWith with no data formatter = %v, want ErrUnsupported", err)
	}
}

func TestFormatOptionsSizeTheCombinedVolumeKey(t *testing.T) {
	for _, tt := range []struct {
		p        FormatParams
		wantBits int
		wantType string
	}{
		{FormatParams{}, 512, ""},
		{FormatParams{Integrity: "hmac(sha256)"}, 512 + 256, "hmac(sha256)"},
		{FormatParams{Integrity: "hmac(sha256)", KeySize: 256}, 256 + 256, "hmac(sha256)"},
		{FormatParams{Integrity: "hmac(sha512)", KeySize: 512}, 512 + 512, "hmac(sha512)"},
		{FormatParams{Cipher: "aes-gcm-random", Integrity: "aead"}, 256, "aead"},
	} {
		opts, kdfOpts := tt.p.toFormatOptions("/dev/null", false)
		if opts.KeySize != tt.wantBits || kdfOpts.KeySize != tt.wantBits {
			t.Errorf("%+v: key size %d/%d bits, want %d", tt.p, opts.KeySize, kdfOpts.KeySize, tt.wantBits)
		}
		if opts.Integrity != tt.wantType {
			t.Errorf("%+v: integrity %q, want %q", tt.p, opts.Integrity, tt.wantType)
		}
	}
}

// The header a format writes for an authenticated segment carries the
// integrity member as cryptsetup 2.7.x writes it, keyslot and digest cover
// the combined key, and the header reads back with HasIntegrity.
func TestFormatWritesTheIntegrityMemberAsCryptsetupDoes(t *testing.T) {
	defer parallel(t)()

	for _, tt := range []struct {
		typ      string
		keyBytes int
	}{
		{"hmac(sha256)", 32 + 32},
		{"hmac(sha256)", 64 + 32},
		{"hmac(sha512)", 64 + 64},
	} {
		path := newImage(t, "integrity.img")
		opts := standardFormatOptions(path)
		opts.Integrity = tt.typ
		opts.KeySize = tt.keyBytes * 8
		var kept int
		opts.keepVolumeKey = func(k enclave.ByteAccess) error {
			return secret.Borrow("test", k, func(b []byte) error { kept = len(b); return nil })
		}
		if err := formatForTest(opts); err != nil {
			t.Fatalf("%s/%d: format: %v", tt.typ, tt.keyBytes, err)
		}
		if kept != tt.keyBytes {
			t.Errorf("%s/%d: kept a %d-byte volume key", tt.typ, tt.keyBytes, kept)
		}

		_, md, err := readHeaderForTest(path)
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		if !md.Segments["0"].HasIntegrity() {
			t.Fatalf("%s: segment 0 has no integrity member", tt.typ)
		}
		if got := md.Keyslots["0"].KeySize; got != tt.keyBytes {
			t.Errorf("%s: keyslot key_size %d, want %d", tt.typ, got, tt.keyBytes)
		}

		js := string(readHeaderJSONArea(t, path))
		i := strings.Index(js, `"integrity":{`)
		if i < 0 {
			t.Fatalf("%s: no integrity object in the JSON area", tt.typ)
		}
		member := js[i : i+strings.Index(js[i:], "}")+1]
		for _, want := range []string{`"type":"` + tt.typ + `"`, `"journal_encryption":"none"`, `"journal_integrity":"none"`} {
			if !strings.Contains(member, want) {
				t.Errorf("%s: integrity member %s lacks %s", tt.typ, member, want)
			}
		}
		if strings.Contains(member, "key_size") {
			t.Errorf("%s: integrity member %s carries key_size; cryptsetup writes none", tt.typ, member)
		}
	}
}

func TestFormatIntegrityDataPassesTheVolumeAndKey(t *testing.T) {
	var gotVolume, gotKey any
	withDataFormatter(t, func(_ context.Context, v, k any) error {
		gotVolume, gotKey = v, k
		return nil
	})
	v := &Volume{}
	vk, err := testVolumeSys().custody.Clone("test", []byte(strings.Repeat("k", 96)))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.formatIntegrityData(context.Background(), vk); err != nil {
		t.Fatalf("formatIntegrityData: %v", err)
	}
	if gotVolume != v {
		t.Error("the formatter was not handed the volume")
	}
	if k, ok := gotKey.(*Key); !ok || k == nil {
		t.Errorf("the formatter was handed %T, want *Key", gotKey)
	}
}

func TestFormatIntegrityDataReportsTheFormatterError(t *testing.T) {
	boom := errors.New("boom")
	withDataFormatter(t, func(context.Context, any, any) error { return boom })
	vk, err := testVolumeSys().custody.Clone("test", []byte(strings.Repeat("k", 64)))
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Volume{}).formatIntegrityData(context.Background(), vk); !errors.Is(err, boom) {
		t.Fatalf("formatIntegrityData = %v, want the formatter's error", err)
	}
}
