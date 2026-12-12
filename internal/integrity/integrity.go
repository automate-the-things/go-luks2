// Package integrity models a LUKS2 authenticated segment: dm-crypt
// authenticated encryption stacked on dm-integrity, as cryptsetup writes it
// (cryptsetup luksFormat --integrity).
//
// A segment declares its data cipher in "encryption" (as any crypt segment)
// and its authentication in "integrity.type". The volume key of such a
// segment is the cipher key followed by the integrity key, and dm-crypt takes
// the whole key and splits it the same way. This package holds the table of
// combinations the module implements, the dm-crypt cipher specification and
// integrity flag each one maps to, and the dm-integrity superblock the kernel
// writes when the segment is formatted.
//
// Algorithm selection follows the cryptographic agility contract: the caller
// names the cipher and the integrity type, the module accepts only entries of
// this table, and FIPS mode admits only the entries marked approved; a
// non-approved entry is refused, never replaced.
package integrity

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/fips"
)

// Journal values cryptsetup records for a segment whose dm-integrity journal
// is neither encrypted nor authenticated, the only journal it writes for
// LUKS2 (journal protection is an integritysetup option, not a LUKS2 one).
const JournalNone = "none"

// Default selection: AES-XTS (aes-xts-plain64, 512-bit key) with
// HMAC-SHA-256 tags, cryptsetup's luksFormat --integrity hmac-sha256.
const (
	DefaultEncryption     = "aes-xts-plain64"
	DefaultType           = "hmac(sha256)"
	DefaultCipherKeyBits  = 512
	cryptIntegrityFlagFmt = "integrity:%d:aead"
)

// Spec is one supported combination of data cipher and integrity type.
type Spec struct {
	// Encryption is the segment's "encryption" value (cryptsetup spec).
	Encryption string
	// Type is the segment's "integrity.type" value, as cryptsetup records it.
	Type string
	// CipherKeyBytes is the length of the data-cipher part of the volume key.
	CipherKeyBytes int
	// IntegrityKeyBytes is the length of the integrity part, which follows
	// the cipher key in the volume key.
	IntegrityKeyBytes int
	// TagBytes is the per-sector tag dm-integrity stores for dm-crypt.
	TagBytes int
	// Approved reports whether FIPS mode admits the combination.
	Approved bool

	capiCipher string // kernel crypto API name of the data cipher, "xts(aes)"
	capiMAC    string // kernel crypto API name of the MAC, "hmac(sha256)"
	ivMode     string // dm-crypt IV generator, "plain64"
}

// table is every combination this module formats and activates. Each is a
// composition cryptsetup itself writes; AEAD modes with random IVs (aes-gcm-
// random, chacha20-poly1305) are not offered: the random-IV collision bound
// of SP 800-38D cannot be held across a disk's lifetime.
var table = []Spec{
	{Encryption: "aes-xts-plain64", Type: "hmac(sha256)", CipherKeyBytes: 64, IntegrityKeyBytes: 32, TagBytes: 32, Approved: true,
		capiCipher: "xts(aes)", capiMAC: "hmac(sha256)", ivMode: "plain64"},
	{Encryption: "aes-xts-plain64", Type: "hmac(sha256)", CipherKeyBytes: 32, IntegrityKeyBytes: 32, TagBytes: 32, Approved: true,
		capiCipher: "xts(aes)", capiMAC: "hmac(sha256)", ivMode: "plain64"},
	{Encryption: "aes-xts-plain64", Type: "hmac(sha512)", CipherKeyBytes: 64, IntegrityKeyBytes: 64, TagBytes: 64, Approved: true,
		capiCipher: "xts(aes)", capiMAC: "hmac(sha512)", ivMode: "plain64"},
	{Encryption: "aes-xts-plain64", Type: "hmac(sha512)", CipherKeyBytes: 32, IntegrityKeyBytes: 64, TagBytes: 64, Approved: true,
		capiCipher: "xts(aes)", capiMAC: "hmac(sha512)", ivMode: "plain64"},
}

// NormalizeType maps cryptsetup's command-line integrity names
// ("hmac-sha256") to the name the header records ("hmac(sha256)"); a name
// already in header form is returned unchanged.
func NormalizeType(name string) string {
	if alg, ok := strings.CutPrefix(name, "hmac-"); ok && alg != "" {
		return "hmac(" + alg + ")"
	}
	return name
}

// Supported lists the combinations, "encryption+type", for messages.
func Supported() string {
	var out []string
	for _, s := range table {
		name := s.Encryption + " with " + s.Type
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return strings.Join(out, ", ")
}

// Lookup returns the combination of encryption and integrity type whose
// whole volume key is volumeKeyBytes long. An unknown combination or key
// length is ErrInvalidArgument; a combination FIPS mode does not admit is
// fips.ErrNotApproved when mode is on.
func Lookup(encryption, integrityType string, volumeKeyBytes int, mode fips.Mode) (Spec, error) {
	integrityType = NormalizeType(integrityType)
	for _, s := range table {
		if s.Encryption != encryption || s.Type != integrityType || s.VolumeKeyBytes() != volumeKeyBytes {
			continue
		}
		if bool(mode) && !s.Approved {
			return Spec{}, &errs.Error{Kind: fips.ErrNotApproved, Detail: fmt.Sprintf(
				"%s with %s integrity is not an approved combination in FIPS mode", encryption, integrityType)}
		}
		return s, nil
	}
	return Spec{}, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: fmt.Sprintf(
		"%s with %s integrity and a %d-byte volume key; the supported combinations are %s (cipher key 256 or 512 bits)",
		encryption, integrityType, volumeKeyBytes, Supported())}
}

// ForFormat returns the combination for a format request: the cipher spec,
// its key size in bits and the integrity type, each zero for its default.
func ForFormat(encryption string, cipherKeyBits int, integrityType string, mode fips.Mode) (Spec, error) {
	if encryption == "" {
		encryption = DefaultEncryption
	}
	if cipherKeyBits == 0 {
		cipherKeyBits = DefaultCipherKeyBits
	}
	if integrityType == "" {
		integrityType = DefaultType
	}
	integrityType = NormalizeType(integrityType)
	if cipherKeyBits%8 != 0 {
		return Spec{}, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: fmt.Sprintf("a %d-bit cipher key is not a whole number of bytes", cipherKeyBits)}
	}
	for _, s := range table {
		if s.Encryption == encryption && s.Type == integrityType && s.CipherKeyBytes == cipherKeyBits/8 {
			return Lookup(encryption, integrityType, s.VolumeKeyBytes(), mode)
		}
	}
	return Spec{}, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: fmt.Sprintf(
		"%s (%d-bit key) with %s integrity; the supported combinations are %s (cipher key 256 or 512 bits)",
		encryption, cipherKeyBits, integrityType, Supported())}
}

// VolumeKeyBytes is the whole volume key: cipher key then integrity key.
func (s Spec) VolumeKeyBytes() int { return s.CipherKeyBytes + s.IntegrityKeyBytes }

// DMCipher is the dm-crypt cipher specification for the combination, as
// cryptsetup builds it: "capi:authenc(hmac(sha256),xts(aes))-plain64".
func (s Spec) DMCipher() string {
	return fmt.Sprintf("capi:authenc(%s,%s)-%s", s.capiMAC, s.capiCipher, s.ivMode)
}

// CryptFlag is the dm-crypt option that stacks the mapping on dm-integrity:
// "integrity:<tag bytes>:aead".
func (s Spec) CryptFlag() string { return fmt.Sprintf(cryptIntegrityFlagFmt, s.TagBytes) }

// SplitKey returns the cipher key and the integrity key of a volume key, as
// sub-slices of key (no copy, so no secret leaves the caller's memory).
func (s Spec) SplitKey(key []byte) (cipherKey, integrityKey []byte, err error) {
	if len(key) != s.VolumeKeyBytes() {
		return nil, nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: fmt.Sprintf(
			"a %d-byte volume key for %s with %s integrity, which takes %d bytes", len(key), s.Encryption, s.Type, s.VolumeKeyBytes())}
	}
	return key[:s.CipherKeyBytes:s.CipherKeyBytes], key[s.CipherKeyBytes:], nil
}

// IsVolumeKeySize reports whether n bytes is the volume key of some
// supported combination, so a keyslot of an authenticated segment written by
// cryptsetup passes the keyslot screen.
func IsVolumeKeySize(n int) bool {
	return slices.ContainsFunc(table, func(s Spec) bool { return s.VolumeKeyBytes() == n })
}
