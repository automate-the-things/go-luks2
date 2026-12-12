package integrity

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/jeremyhahn/go-luks2/internal/errs"
)

// SuperblockSize is the bytes of the dm-integrity superblock this package
// reads: the first 512-byte sector at the start of the integrity area.
const SuperblockSize = 512

// superblockMagic is dm-integrity's SB_MAGIC, "integrt" and a NUL.
var superblockMagic = [8]byte{'i', 'n', 't', 'e', 'g', 'r', 't', 0}

// Superblock flags (linux drivers/md/dm-integrity.c).
const (
	FlagHaveJournalMAC = 0x1
	FlagRecalculating  = 0x2
	FlagDirtyBitmap    = 0x4
	FlagFixedPadding   = 0x8
	FlagFixedHMAC      = 0x10
	FlagInline         = 0x20
)

// maxSuperblockVersion is the newest layout this package reads (SB_VERSION_6).
const maxSuperblockVersion = 6

// Superblock is the dm-integrity superblock the kernel writes when it formats
// the integrity area of an authenticated segment.
type Superblock struct {
	Version               uint8
	Log2InterleaveSectors uint8
	TagSize               uint16
	JournalSections       uint32
	ProvidedDataSectors   uint64 // 512-byte sectors dm-integrity exposes
	Flags                 uint32
	Log2SectorsPerBlock   uint8
}

// BlockSize is the dm-integrity block size in bytes (the segment's sector size).
func (sb Superblock) BlockSize() int { return SuperblockSize << sb.Log2SectorsPerBlock }

// IsZero reports whether b, the first sector of an integrity area, is all
// zeros: an area the kernel has not formatted yet, which it formats when a
// dm-integrity table is first loaded over it.
func IsZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// ParseSuperblock decodes the superblock in b, the first sector of the
// integrity area. A missing magic, an unknown version, a zero tag size or a
// zero data size is ErrInvalidHeader: such an area is not a formatted
// dm-integrity device and is never mapped.
func ParseSuperblock(b []byte) (Superblock, error) {
	if len(b) < 64 {
		return Superblock{}, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: fmt.Sprintf("a %d-byte dm-integrity superblock buffer; the superblock is 64 bytes", len(b))}
	}
	if !bytes.Equal(b[:8], superblockMagic[:]) {
		return Superblock{}, &errs.Error{Kind: errs.ErrInvalidHeader, Detail: "the integrity area carries no dm-integrity superblock (the segment was never formatted)"}
	}
	le := binary.LittleEndian
	sb := Superblock{
		Version:               b[8],
		Log2InterleaveSectors: b[9],
		TagSize:               le.Uint16(b[10:12]),
		JournalSections:       le.Uint32(b[12:16]),
		ProvidedDataSectors:   le.Uint64(b[16:24]),
		Flags:                 le.Uint32(b[24:28]),
		Log2SectorsPerBlock:   b[28],
	}
	switch {
	case sb.Version == 0 || sb.Version > maxSuperblockVersion:
		return Superblock{}, &errs.Error{Kind: errs.ErrInvalidHeader, Detail: fmt.Sprintf("dm-integrity superblock version %d; this package reads versions 1 to %d", sb.Version, maxSuperblockVersion)}
	case sb.TagSize == 0:
		return Superblock{}, &errs.Error{Kind: errs.ErrInvalidHeader, Detail: "the dm-integrity superblock declares a zero tag size"}
	case sb.ProvidedDataSectors == 0:
		return Superblock{}, &errs.Error{Kind: errs.ErrInvalidHeader, Detail: "the dm-integrity superblock declares no data sectors"}
	case sb.Log2SectorsPerBlock > 3:
		return Superblock{}, &errs.Error{Kind: errs.ErrInvalidHeader, Detail: fmt.Sprintf("the dm-integrity superblock declares %d-byte blocks; LUKS2 sectors are 512 to 4096 bytes", SuperblockSize<<sb.Log2SectorsPerBlock)}
	case sb.Flags&FlagInline != 0:
		return Superblock{}, &errs.Error{Kind: errs.ErrInvalidHeader, Detail: "the dm-integrity superblock declares inline tags (inline-hw-tags), which this package does not map"}
	}
	return sb, nil
}

// Check reports whether the superblock fits the segment it serves: the tag
// size the combination stores and the segment's sector size.
func (sb Superblock) Check(s Spec, sectorSize int) error {
	if int(sb.TagSize) != s.TagBytes {
		return &errs.Error{Kind: errs.ErrInvalidHeader, Detail: fmt.Sprintf(
			"the dm-integrity superblock stores %d-byte tags; %s with %s integrity stores %d", sb.TagSize, s.Encryption, s.Type, s.TagBytes)}
	}
	if sb.BlockSize() != sectorSize {
		return &errs.Error{Kind: errs.ErrInvalidHeader, Detail: fmt.Sprintf(
			"the dm-integrity superblock declares %d-byte blocks; the segment's sector size is %d", sb.BlockSize(), sectorSize)}
	}
	return nil
}
