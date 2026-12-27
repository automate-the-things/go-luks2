// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

// Package integrity is the parameter model of an authenticated LUKS2 segment:
// dm-crypt authenticated encryption over dm-integrity, as cryptsetup writes it
// for luksFormat --integrity. It decides which combinations of segment
// encryption and integrity type this module supports, which of them FIPS
// 140-3 mode admits, how the volume key splits into a cipher key and an
// integrity key, and the dm-crypt table strings cryptsetup loads for each.
//
// It does no I/O of its own and holds no key material: FormatData only passes
// the volume and its key on to the data formatter pkg/dmcrypt registers. Params carries only sizes, never
// slices of the secret, so the volume key stays one enclave buffer handled
// exactly as an unauthenticated volume key is; activation hands it to the
// kernel whole and dm-crypt splits it.
//
// Sizes follow cryptsetup's lib/utils_crypt.c crypt_parse_integrity_mode
// (hmac-sha256: a 32-byte key; hmac-sha512: a 64-byte key; aead: no separate
// key) and its integrity tag sizes (hmac(sha256): 32 bytes, hmac(sha512): 64
// bytes; aes-gcm-random: a 16-byte GCM tag plus the 12-byte random IV dm-crypt
// stores beside it, 28 bytes), and cryptsetup-luksFormat(8) --integrity.
package integrity

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/jeremyhahn/go-luks2/internal/device"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/fips"
	"github.com/jeremyhahn/go-luks2/internal/header"
)

// JournalNone is the journal_encryption and journal_integrity value cryptsetup
// writes by default, and the only one this package accepts.
const JournalNone = "none"

// Combination names a segment encryption and an integrity type.
type Combination struct {
	Encryption string // segment "encryption", e.g. "aes-xts-plain64"
	Type       string // segment integrity "type", e.g. "hmac(sha256)"
}

// Default is the combination an empty encryption and type select:
// aes-xts-plain64 with HMAC-SHA-256 tags.
var Default = Combination{Encryption: "aes-xts-plain64", Type: "hmac(sha256)"}

// entry is one supported combination.
type entry struct {
	Combination
	cipherKeyBytes    []int  // accepted cipher key sizes
	integrityKeyBytes int    // the integrity key that follows the cipher key; 0 for aead
	tagBytes          int    // per-sector tag dm-integrity stores
	approved          bool   // admitted in FIPS 140-3 mode
	dmCipher          string // the dm-crypt cipher cryptsetup loads
	refusal           string // why FIPS mode refuses it, when it does
}

// table is the closed set of supported combinations. Anything not in it --
// crc32c, crc32, xxhash64, poly1305, hmac(sha1), cmac(aes), none, an unknown
// name -- is ErrUnsupported.
var table = []entry{
	{
		Combination:       Default,
		cipherKeyBytes:    []int{32, 64},
		integrityKeyBytes: 32,
		tagBytes:          32,
		approved:          true,
		dmCipher:          "capi:authenc(hmac(sha256),xts(aes))-plain64",
	},
	{
		Combination:       Combination{Encryption: "aes-xts-plain64", Type: "hmac(sha512)"},
		cipherKeyBytes:    []int{32, 64},
		integrityKeyBytes: 64,
		tagBytes:          64,
		approved:          true,
		dmCipher:          "capi:authenc(hmac(sha512),xts(aes))-plain64",
	},
	{
		Combination:    Combination{Encryption: "aes-gcm-random", Type: "aead"},
		cipherKeyBytes: []int{32},
		tagBytes:       28,
		approved:       false,
		dmCipher:       "capi:gcm(aes)-random",
		// SP 800-38D 8.3 bounds random-IV GCM to 2^32 invocations under one
		// key; one key across every sector of a disk, rewritten over its
		// life, is not held to that bound.
		refusal: "aes-gcm-random with aead integrity: random-IV AES-GCM under one key across every sector of a disk exceeds the SP 800-38D invocation bound",
	},
}

// Params is a supported combination with its cipher key size fixed.
type Params struct {
	e              *entry
	cipherKeyBytes int
}

// Select resolves a combination for a new segment. An empty encryption or
// integrityType means Default's. cipherKeyBytes must be one the combination
// accepts. An unknown combination or key size is ErrUnsupported. A combination
// FIPS mode does not admit is fips.ErrNotApproved when mode is on.
func Select(encryption, integrityType string, cipherKeyBytes int, mode fips.Mode) (Params, error) {
	if encryption == "" {
		encryption = Default.Encryption
	}
	if integrityType == "" {
		integrityType = Default.Type
	}
	e, err := lookup(encryption, integrityType)
	if err != nil {
		return Params{}, err
	}
	if !e.acceptsCipherKey(cipherKeyBytes) {
		return Params{}, &errs.Error{Kind: device.ErrUnsupported, Detail: fmt.Sprintf(
			"%s with %s integrity and a %d-byte cipher key; supported: %s", encryption, integrityType, cipherKeyBytes, supported())}
	}
	return admit(e, cipherKeyBytes, mode)
}

// DataFormatter formats and wipes the data area of a freshly formatted
// authenticated volume: volume is a *luks2.Volume and key a *luks2.Key. The
// arguments are typed any because pkg/luks2 imports this package and the
// formatter lives in pkg/dmcrypt, which imports pkg/luks2.
type DataFormatter func(ctx context.Context, volume, key any) error

var dataFormatter atomic.Pointer[DataFormatter]

// SetDataFormatter registers f as the data formatter and returns the one it
// replaces (nil if none). pkg/dmcrypt registers itself from init; tests swap
// in fakes and restore the previous one.
func SetDataFormatter(f DataFormatter) (previous DataFormatter) {
	var p *DataFormatter
	if f != nil {
		p = &f
	}
	if old := dataFormatter.Swap(p); old != nil {
		return *old
	}
	return nil
}

// HasDataFormatter reports whether a data formatter is registered.
func HasDataFormatter() bool { return dataFormatter.Load() != nil }

// FormatData runs the registered data formatter. With none registered it is
// ErrUnsupported and nothing is formatted; a caller checks HasDataFormatter
// before it writes the header.
func FormatData(ctx context.Context, volume, key any) error {
	f := dataFormatter.Load()
	if f == nil {
		return &errs.Error{Kind: device.ErrUnsupported,
			Detail: "no integrity data formatter is registered; import pkg/dmcrypt"}
	}
	return (*f)(ctx, volume, key)
}

// FromSegment resolves the combination an existing segment declares, for a
// volume key of volumeKeyBytes (the digest's key size). The segment must carry
// an integrity object with journal_encryption and journal_integrity "none";
// a key_size it declares must match the table; and the volume key, less the
// integrity key, must be a cipher key size the combination accepts. Anything
// else is ErrUnsupported.
//
// A nil segment, or one without an integrity object, is ErrInvalidArgument, and
// an integrity object that does not parse returns the error of
// header.Segment.Integrity. A combination FIPS mode does not admit is
// fips.ErrNotApproved when mode is on.
func FromSegment(seg *header.Segment, volumeKeyBytes int, mode fips.Mode) (Params, error) {
	if seg == nil {
		return Params{}, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "no segment"}
	}
	integ, ok, err := seg.Integrity()
	if err != nil {
		return Params{}, err
	}
	if !ok {
		return Params{}, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "the segment declares no integrity object"}
	}
	if integ.JournalEncryption != JournalNone || integ.JournalIntegrity != JournalNone {
		return Params{}, &errs.Error{Kind: device.ErrUnsupported, Detail: fmt.Sprintf(
			"integrity journal_encryption %q and journal_integrity %q; only %q is supported for both",
			integ.JournalEncryption, integ.JournalIntegrity, JournalNone)}
	}
	e, err := lookup(seg.Encryption, integ.Type)
	if err != nil {
		return Params{}, err
	}
	if integ.KeySize != nil && *integ.KeySize != int64(e.integrityKeyBytes) {
		return Params{}, &errs.Error{Kind: device.ErrUnsupported, Detail: fmt.Sprintf(
			"%s integrity declares a key_size of %d bytes; %s takes %d", integ.Type, *integ.KeySize, integ.Type, e.integrityKeyBytes)}
	}
	cipherKeyBytes := volumeKeyBytes - e.integrityKeyBytes
	if !e.acceptsCipherKey(cipherKeyBytes) {
		return Params{}, &errs.Error{Kind: device.ErrUnsupported, Detail: fmt.Sprintf(
			"a %d-byte volume key for %s with %s integrity; supported: %s", volumeKeyBytes, seg.Encryption, integ.Type, supported())}
	}
	return admit(e, cipherKeyBytes, mode)
}

// Combination reports the segment encryption and integrity type.
func (p Params) Combination() Combination { return p.e.Combination }

// VolumeKeyBytes is the size of the volume key: the cipher key and the
// integrity key together.
func (p Params) VolumeKeyBytes() int { return p.cipherKeyBytes + p.e.integrityKeyBytes }

// KeyLayout reports how the volume key divides: the cipher key first, then the
// integrity key. That is the authenc key layout dm-crypt expects
// (drivers/md/dm-crypt.c crypt_ctr_auth_cipher, crypt_setkey: the last
// key_mac_size bytes are the MAC key). Only sizes are returned, never slices of
// the key, so the volume key stays one buffer.
func (p Params) KeyLayout() (cipherKeyBytes, integrityKeyBytes int) {
	return p.cipherKeyBytes, p.e.integrityKeyBytes
}

// TagBytes is the per-sector tag dm-integrity stores.
func (p Params) TagBytes() int { return p.e.tagBytes }

// Approved reports whether FIPS 140-3 mode admits the combination.
func (p Params) Approved() bool { return p.e.approved }

// DMCryptCipher is the dm-crypt cipher argument cryptsetup loads, e.g.
// "capi:authenc(hmac(sha256),xts(aes))-plain64".
func (p Params) DMCryptCipher() string { return p.e.dmCipher }

// DMCryptIntegrityArg is the dm-crypt optional argument naming the tag size
// and the authenticated mode, e.g. "integrity:32:aead".
func (p Params) DMCryptIntegrityArg() string {
	return fmt.Sprintf("integrity:%d:aead", p.e.tagBytes)
}

// lookup finds the table entry for encryption and integrityType.
func lookup(encryption, integrityType string) (*entry, error) {
	for i := range table {
		if table[i].Encryption == encryption && table[i].Type == integrityType {
			return &table[i], nil
		}
	}
	return nil, &errs.Error{Kind: device.ErrUnsupported, Detail: fmt.Sprintf(
		"%s with %s integrity; supported: %s", encryption, integrityType, supported())}
}

// admit applies the FIPS gate.
func admit(e *entry, cipherKeyBytes int, mode fips.Mode) (Params, error) {
	if bool(mode) && !e.approved {
		return Params{}, &errs.Error{Kind: fips.ErrNotApproved, Detail: e.refusal}
	}
	return Params{e: e, cipherKeyBytes: cipherKeyBytes}, nil
}

func (e *entry) acceptsCipherKey(n int) bool { return slices.Contains(e.cipherKeyBytes, n) }

// supported names the table for an error detail.
func supported() string {
	parts := make([]string, 0, len(table))
	for i := range table {
		sizes := make([]string, 0, len(table[i].cipherKeyBytes))
		for _, size := range table[i].cipherKeyBytes {
			sizes = append(sizes, fmt.Sprint(size))
		}
		parts = append(parts, fmt.Sprintf("%s with %s (cipher key %s bytes)",
			table[i].Encryption, table[i].Type, strings.Join(sizes, " or ")))
	}
	return strings.Join(parts, ", ")
}

// VolumeKeySizes returns, ascending and without repeats, every volume key
// size in bytes (cipher key plus integrity key) some supported combination
// takes. Keyslot screening admits these sizes next to the AES data-cipher
// sizes, so the keyslots of an authenticated segment open.
func VolumeKeySizes() []int {
	var sizes []int
	for i := range table {
		for _, c := range table[i].cipherKeyBytes {
			sizes = append(sizes, c+table[i].integrityKeyBytes)
		}
	}
	slices.Sort(sizes)
	return slices.Compact(sizes)
}
