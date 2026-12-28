// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2

import (
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/fips"
	"github.com/jeremyhahn/go-luks2/internal/header"
)

// TestUnsupportedErrorTexts: every group of refusal that shares ErrUnsupported
// names what is not supported, and none of them blames the page cache.
func TestUnsupportedErrorTexts(t *testing.T) {
	mode := func(on bool) func() fips.Mode {
		return func() fips.Mode { return fips.Mode(on) }
	}
	activate := func(integrity string, keyBytes int) error {
		_, _, err := activationSegmentWithFIPS(integrityMetadata(t, "aes-xts-plain64", integrity, keyBytes), mode(false))
		return err
	}
	keyslotCipher := func(spec string, bits int, on bool) error {
		_, err := resolveKeyslotArea(spec, bits, 64, fips.Mode(on))
		return err
	}
	_, areaErr := parseKeyslotAreaEncryption("serpent-xts-plain64")

	tests := []struct {
		name string
		err  error
		also error // a second sentinel the error matches, or nil
		want string
	}{
		{"data cipher", FormatParams{Cipher: "serpent-xts-plain64", KeySize: 512}.validateWith(mode(false)), nil, "serpent-xts-plain64 with a 512-bit key"},
		{"data key size", FormatParams{Cipher: "aes-cbc-essiv:sha256", KeySize: 512}.validateWith(mode(false)), nil, "aes-cbc-essiv:sha256 with a 512-bit key"},
		{"kdf", KDFParams{Type: "scrypt"}.Validate(), nil, "scrypt"},
		{"sha1 for a new keyslot", refuseSHA1ForCreation(kdfTypePBKDF2, "sha1", fips.Mode(false)), ErrInvalidArgument, "sha1"},
		{"new keyslot cipher", keyslotCipher("serpent-xts-plain64", 0, false), nil, `keyslot cipher "serpent-xts-plain64"`},
		{"keyslot cipher in FIPS mode", keyslotCipher("aes-cbc-essiv:sha256", 256, true), ErrFIPSNotApproved, "not approved in FIPS 140-3 mode"},
		{"keyslot key size in FIPS mode", keyslotCipher("aes-xts-plain64", 384, true), ErrFIPSNotApproved, "keyslot key size of 384 bits"},
		{"keyslot area cipher on disk", areaErr, ErrKeyslotNotFound, `area encryption "serpent-xts-plain64"`},
		{"header checksum", reclassifyUnsupportedChecksum(&errs.Error{Kind: ErrInvalidHeader, Detail: `checksum algorithm "sha512"`, Err: header.ErrUnsupportedHeaderChecksum}), ErrInvalidHeader, `checksum algorithm "sha512"`},
		{"integrity type", activate(`{"type":"crc32c","journal_encryption":"none","journal_integrity":"none"}`, 64), nil, "crc32c integrity"},
		{"integrity journal", activate(`{"type":"hmac(sha256)","journal_encryption":"cbc(aes)","journal_integrity":"none"}`, 64), nil, `journal_encryption "cbc(aes)"`},
		{"integrity key size", activate(`{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none"}`, 80), nil, "80-byte volume key"},
		{"datashift resilience", checkReencryptSupported(header.ReencryptKeyslot{Mode: "reencrypt", Direction: "forward", Resilience: header.ReencryptResilienceDatashift}, "aes-xts-plain64"), nil, "datashift resilience"},
		{"reencryption cipher in FIPS mode", reencryptFIPSCipher(fips.Mode(true), "aes-cbc-essiv:sha256"), ErrFIPSNotApproved, "aes-cbc-essiv:sha256 is not FIPS-approved"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !errors.Is(tt.err, ErrUnsupported) {
				t.Fatalf("got %v, want ErrUnsupported", tt.err)
			}
			if tt.also != nil && !errors.Is(tt.err, tt.also) {
				t.Errorf("got %v, want it to match %v too", tt.err, tt.also)
			}
			msg := tt.err.Error()
			for _, want := range []string{"not supported", tt.want} {
				if !strings.Contains(msg, want) {
					t.Errorf("message is %q, want it to contain %q", msg, want)
				}
			}
			for _, wrong := range []string{"page cache", "medium"} {
				if strings.Contains(msg, wrong) {
					t.Errorf("message is %q, want no %q in it", msg, wrong)
				}
			}
		})
	}
}
