// Package integrity maps a LUKS2 authenticated segment -- dm-crypt
// authenticated encryption over dm-integrity, as cryptsetup --integrity
// writes it -- onto the two device-mapper tables that activate it.
//
// A segment is authenticated when it carries an "integrity" object. Its
// "encryption" names the cipher and integrity.type the tag; together they
// select one Mode. The volume key is the cipher key followed by the
// integrity key, as cryptsetup lays it out and as dm-crypt takes it, so the
// integrity key is held, wiped and handed to the kernel exactly as the volume
// key is: it is part of it.
//
// What a per-sector tag detects: a sector whose ciphertext or tag was
// modified, or a sector moved to another position (the tag covers the sector
// number), fails to read with an I/O error instead of returning altered data.
// A sector replaced by an older authentic copy of itself, at the same
// position, carries a valid tag and is not detected by any mode here.
//
// The package does no I/O: it decodes the dm-integrity superblock it is given
// and builds table parameters.
package integrity

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	devmapper "github.com/anatol/devmapper.go"

	"github.com/jeremyhahn/go-luks2/internal/device"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/fips"
	"github.com/jeremyhahn/go-luks2/internal/header"
)

// JournalNone is the value cryptsetup records for integrity.journal_encryption
// and integrity.journal_integrity when the dm-integrity journal is neither
// encrypted nor authenticated, the only journal this package maps.
const JournalNone = "none"

// SubdeviceSuffix is appended to a mapping's name to name its dm-integrity
// device, as cryptsetup names it ("<name>_dif").
const SubdeviceSuffix = "_dif"

// Mode is one authenticated-encryption combination this package maps.
type Mode struct {
	// Encryption is the segment's "encryption" member, e.g. "aes-xts-plain64".
	Encryption string
	// Integrity is the segment's integrity.type, e.g. "hmac(sha256)".
	Integrity string
	// KernelCipher is the dm-crypt cipher specification.
	KernelCipher string
	// TagSize is the per-sector tag dm-integrity stores for dm-crypt, in bytes.
	TagSize int
	// IntegrityKeySize is the length of the integrity key, the tail of the
	// volume key, in bytes.
	IntegrityKeySize int
	// CipherKeySizes are the cipher key lengths the mode accepts, in bytes.
	CipherKeySizes []int
	// DefaultCipherKeySize is the cipher key length cryptsetup picks.
	DefaultCipherKeySize int
	// FIPSCipherKeySizes are the cipher key lengths FIPS 140-3 mode admits;
	// empty when the mode is not approved at all.
	FIPSCipherKeySizes []int
}

// Default is the mode a caller gets without choosing: AES-XTS with
// HMAC-SHA-256 tags, cryptsetup's --cipher aes-xts-plain64 --integrity
// hmac-sha256.
const (
	DefaultEncryption = "aes-xts-plain64"
	DefaultIntegrity  = "hmac(sha256)"
)

var modes = []Mode{
	{
		Encryption:           "aes-xts-plain64",
		Integrity:            "hmac(sha256)",
		KernelCipher:         "capi:authenc(hmac(sha256),xts(aes))-plain64",
		TagSize:              32,
		IntegrityKeySize:     32,
		CipherKeySizes:       []int{32, 64},
		DefaultCipherKeySize: 64,
		FIPSCipherKeySizes:   []int{32, 64},
	},
	{
		Encryption:           "aes-xts-plain64",
		Integrity:            "hmac(sha512)",
		KernelCipher:         "capi:authenc(hmac(sha512),xts(aes))-plain64",
		TagSize:              64,
		IntegrityKeySize:     64,
		CipherKeySizes:       []int{32, 64},
		DefaultCipherKeySize: 64,
		FIPSCipherKeySizes:   []int{32, 64},
	},
}

// Modes lists the supported combinations as "encryption/integrity", sorted.
func Modes() []string {
	out := make([]string, 0, len(modes))
	for _, m := range modes {
		out = append(out, m.Encryption+"/"+m.Integrity)
	}
	sort.Strings(out)
	return out
}

// Lookup returns the mode for a segment's encryption and integrity.type. An
// unknown combination is refused with device.ErrUnsupported (the library's
// ErrUnsupported) naming what is supported.
func Lookup(encryption, integrity string) (Mode, error) {
	for _, m := range modes {
		if m.Encryption == encryption && m.Integrity == integrity {
			return m, nil
		}
	}
	return Mode{}, &errs.Error{Kind: device.ErrUnsupported,
		Detail: fmt.Sprintf("authenticated encryption %q with integrity %q is not supported; supported: %s",
			encryption, integrity, strings.Join(Modes(), ", "))}
}

// ParseIntegrity accepts an integrity type as the header records it
// ("hmac(sha256)") or as cryptsetup's --integrity flag spells it
// ("hmac-sha256") and returns the header form.
func ParseIntegrity(s string) string {
	if alg, ok := strings.CutPrefix(s, "hmac-"); ok && !strings.ContainsAny(alg, "()") {
		return "hmac(" + alg + ")"
	}
	return s
}

// FromSegment resolves an authenticated segment to its mode and cipher key
// length, given the length of the volume key its digest binds. ok is false
// for a segment with no integrity object. A combination this package does not
// map -- an unknown cipher or tag, an encrypted or authenticated journal, a
// key_size other than the mode's -- is refused with device.ErrUnsupported; a
// key length the mode cannot use with errs.ErrInvalidHeader.
func FromSegment(segment *header.Segment, volumeKeySize int) (m Mode, cipherKeySize int, ok bool, err error) {
	if !segment.HasIntegrity() {
		return Mode{}, 0, false, nil
	}
	in, valid := segment.Integrity()
	if !valid {
		return Mode{}, 0, true, &errs.Error{Kind: errs.ErrInvalidHeader, Detail: "the segment's integrity member is not an object"}
	}
	if in.JournalEncryption != JournalNone || in.JournalIntegrity != JournalNone {
		return Mode{}, 0, true, &errs.Error{Kind: device.ErrUnsupported,
			Detail: fmt.Sprintf("a dm-integrity journal with encryption %q and integrity %q is not supported; only %q for both",
				in.JournalEncryption, in.JournalIntegrity, JournalNone)}
	}
	if m, err = Lookup(segment.Encryption, in.Type); err != nil {
		return Mode{}, 0, true, err
	}
	if size, present := segment.IntegrityKeySize(); present && size != int64(m.IntegrityKeySize) {
		return Mode{}, 0, true, &errs.Error{Kind: device.ErrUnsupported,
			Detail: fmt.Sprintf("integrity key_size %d is not the %d bytes %s takes", size, m.IntegrityKeySize, m.Integrity)}
	}
	if cipherKeySize, err = m.CipherKeySize(volumeKeySize); err != nil {
		return Mode{}, 0, true, &errs.Error{Kind: errs.ErrInvalidHeader, Detail: "the authenticated segment's volume key", Err: err}
	}
	return m, cipherKeySize, true, nil
}

// Record writes the mode onto a segment as cryptsetup records it: the
// encryption member and an integrity object with no journal encryption or
// integrity.
func (m Mode) Record(segment *header.Segment) {
	segment.Encryption = m.Encryption
	segment.SetIntegrity(header.SegmentIntegrity{Type: m.Integrity, JournalEncryption: JournalNone, JournalIntegrity: JournalNone})
}

// KeySize returns the volume key length for a cipher key length: the cipher
// key followed by the integrity key.
func (m Mode) KeySize(cipherKeySize int) int { return cipherKeySize + m.IntegrityKeySize }

// DefaultKeySize is the volume key length cryptsetup picks for the mode.
func (m Mode) DefaultKeySize() int { return m.KeySize(m.DefaultCipherKeySize) }

// CipherKeySize splits a volume key length into its cipher key length and
// checks it is one the mode accepts.
func (m Mode) CipherKeySize(volumeKeySize int) (int, error) {
	n := volumeKeySize - m.IntegrityKeySize
	for _, ok := range m.CipherKeySizes {
		if n == ok {
			return n, nil
		}
	}
	return 0, &errs.Error{Kind: errs.ErrInvalidArgument,
		Detail: fmt.Sprintf("a volume key of %d bytes cannot key %s with %s: the key is the cipher key (%s bytes) followed by a %d-byte integrity key",
			volumeKeySize, m.Encryption, m.Integrity, joinInts(m.CipherKeySizes), m.IntegrityKeySize)}
}

// RequireFIPS refuses the mode, or its cipher key length, when FIPS 140-3
// mode is on and the combination is not approved. It never substitutes one.
func (m Mode) RequireFIPS(mode fips.Mode, cipherKeySize int) error {
	if !bool(mode) {
		return nil
	}
	for _, ok := range m.FIPSCipherKeySizes {
		if cipherKeySize == ok {
			return nil
		}
	}
	return &errs.Error{Kind: fips.ErrNotApproved,
		Detail: fmt.Sprintf("authenticated encryption %s with integrity %s and a %d-byte cipher key", m.Encryption, m.Integrity, cipherKeySize)}
}

// CryptFlag is the dm-crypt optional parameter that puts the target on
// dm-integrity tags.
func (m Mode) CryptFlag() string { return fmt.Sprintf("integrity:%d:aead", m.TagSize) }

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = fmt.Sprint(n)
	}
	return strings.Join(s, " or ")
}

// dm-integrity superblock (drivers/md/dm-integrity.c, struct superblock).
const (
	// SuperblockSize is the bytes read at the segment offset to decode it.
	SuperblockSize = 512

	superblockMagic = "integrt\x00"

	flagHaveJournalMAC = 0x1
	flagRecalculating  = 0x2
	flagFixedPadding   = 0x8
	flagFixedHMAC      = 0x10
	flagInline         = 0x20
)

// Superblock is the part of a dm-integrity superblock activation needs.
type Superblock struct {
	Version             uint8
	TagSize             int
	JournalSections     uint32
	ProvidedDataSectors uint64 // 512-byte sectors dm-integrity offers above it
	Flags               uint32
	BlockSize           int // bytes
}

// FixedPadding reports the superblock's fixed-padding flag, which the table
// that activates it repeats.
func (s Superblock) FixedPadding() bool { return s.Flags&flagFixedPadding != 0 }

// ParseSuperblock decodes the dm-integrity superblock at the start of b. A
// buffer that holds none is refused with errs.ErrInvalidHeader.
func ParseSuperblock(b []byte) (Superblock, error) {
	if len(b) < SuperblockSize {
		return Superblock{}, &errs.Error{Kind: errs.ErrInvalidHeader,
			Detail: fmt.Sprintf("a dm-integrity superblock is %d bytes; %d were given", SuperblockSize, len(b))}
	}
	if string(b[:8]) != superblockMagic {
		return Superblock{}, &errs.Error{Kind: errs.ErrInvalidHeader,
			Detail: "no dm-integrity superblock at the segment offset"}
	}
	log2Sectors := b[28]
	if log2Sectors > 3 {
		return Superblock{}, &errs.Error{Kind: errs.ErrInvalidHeader,
			Detail: fmt.Sprintf("dm-integrity superblock declares 2^%d sectors per block; at most 8 (4096 bytes) exist", log2Sectors)}
	}
	return Superblock{
		Version:             b[8],
		TagSize:             int(binary.LittleEndian.Uint16(b[10:12])),
		JournalSections:     binary.LittleEndian.Uint32(b[12:16]),
		ProvidedDataSectors: binary.LittleEndian.Uint64(b[16:24]),
		Flags:               binary.LittleEndian.Uint32(b[24:28]),
		BlockSize:           512 << log2Sectors,
	}, nil
}

// Check confirms the superblock is the one the header's segment describes:
// the mode's tag size, the segment's sector size, a journal that is neither
// encrypted nor authenticated, and tags kept by dm-crypt.
func (s Superblock) Check(m Mode, sectorSize int) error {
	bad := func(format string, a ...any) error {
		return &errs.Error{Kind: errs.ErrInvalidHeader, Detail: "dm-integrity superblock " + fmt.Sprintf(format, a...)}
	}
	switch {
	case s.TagSize != m.TagSize:
		return bad("keeps %d-byte tags; %s needs %d", s.TagSize, m.Integrity, m.TagSize)
	case s.BlockSize != sectorSize:
		return bad("has %d-byte blocks; the segment's sector size is %d", s.BlockSize, sectorSize)
	case s.Flags&flagHaveJournalMAC != 0:
		return bad("authenticates its journal; the header records journal_integrity %q", JournalNone)
	case s.Flags&(flagInline|flagFixedHMAC|flagRecalculating) != 0:
		return bad("declares flags %#x that a dm-crypt-tagged device never carries", s.Flags)
	case s.ProvidedDataSectors == 0 || s.ProvidedDataSectors%uint64(sectorSize/512) != 0:
		return bad("provides %d sectors, not a positive multiple of the %d-byte sector", s.ProvidedDataSectors, sectorSize)
	}
	return nil
}

// FormatTable is the dm-integrity table that, loaded over a device whose
// first block at offset is zeroed, makes the kernel write a fresh superblock
// for the mode. It maps one block; the provided size is read back from the
// superblock it writes.
func FormatTable(device string, offset uint64, m Mode, sectorSize int) devmapper.IntegrityTable {
	return devmapper.IntegrityTable{
		Length:   uint64(sectorSize),
		Device:   device,
		Offset:   offset,
		TagSize:  uint64(m.TagSize),
		Mode:     "J",
		Features: []string{fmt.Sprintf("block_size:%d", sectorSize), "fix_padding"},
	}
}

// Table is the dm-integrity table that maps an existing superblock's
// provided sectors.
func Table(device string, offset uint64, sb Superblock) devmapper.IntegrityTable {
	features := []string{fmt.Sprintf("block_size:%d", sb.BlockSize)}
	if sb.FixedPadding() {
		features = append(features, "fix_padding")
	}
	return devmapper.IntegrityTable{
		Length:   sb.ProvidedDataSectors * 512,
		Device:   device,
		Offset:   offset,
		TagSize:  uint64(sb.TagSize),
		Mode:     "J",
		Features: features,
	}
}

// CryptTable is the dm-crypt table over the dm-integrity device subdevice
// ("major:minor"); the key is passed by keyring id.
func CryptTable(subdevice string, sb Superblock, m Mode, ivTweak uint64, sectorSize int, keyID string) devmapper.CryptTable {
	return devmapper.CryptTable{
		Length:        sb.ProvidedDataSectors * 512,
		BackendDevice: subdevice,
		Encryption:    m.KernelCipher,
		KeyID:         keyID,
		IVTweak:       ivTweak,
		Flags:         []string{m.CryptFlag()},
		SectorSize:    uint64(sectorSize),
	}
}
