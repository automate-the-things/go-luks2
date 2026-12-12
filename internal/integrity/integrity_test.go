package integrity

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/device"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/fips"
	"github.com/jeremyhahn/go-luks2/internal/header"
)

// TestDefaultMode is the row's default: AES-XTS with HMAC-SHA-256 tags and a
// 768-bit volume key, the cipher key first and the integrity key after it, as
// cryptsetup --integrity hmac-sha256 writes it.
func TestDefaultMode(t *testing.T) {
	m, err := Lookup(DefaultEncryption, DefaultIntegrity)
	if err != nil {
		t.Fatal(err)
	}
	if m.Encryption != "aes-xts-plain64" || m.Integrity != "hmac(sha256)" {
		t.Fatalf("default mode = %s/%s", m.Encryption, m.Integrity)
	}
	if got := m.DefaultKeySize(); got != 96 {
		t.Errorf("DefaultKeySize() = %d, want 96 (64-byte cipher key + 32-byte HMAC key)", got)
	}
	if m.KernelCipher != "capi:authenc(hmac(sha256),xts(aes))-plain64" {
		t.Errorf("KernelCipher = %q", m.KernelCipher)
	}
	if got := m.CryptFlag(); got != "integrity:32:aead" {
		t.Errorf("CryptFlag() = %q", got)
	}
}

func TestLookupRefusesUnknownCombinations(t *testing.T) {
	for _, tt := range [][2]string{
		{"aes-xts-plain64", "hmac(sha1)"},
		{"aes-cbc-essiv:sha256", "hmac(sha256)"},
		{"aes-gcm-random", "aead"},
		{"aes-xts-plain64", ""},
	} {
		_, err := Lookup(tt[0], tt[1])
		if !errors.Is(err, device.ErrUnsupported) || !strings.Contains(err.Error(), "aes-xts-plain64/hmac(sha256)") {
			t.Errorf("Lookup(%q, %q) = %v, want ErrUnsupported listing the supported modes", tt[0], tt[1], err)
		}
	}
}

func TestParseIntegrity(t *testing.T) {
	for in, want := range map[string]string{
		"hmac-sha256":  "hmac(sha256)",
		"hmac-sha512":  "hmac(sha512)",
		"hmac(sha256)": "hmac(sha256)",
		"aead":         "aead",
	} {
		if got := ParseIntegrity(in); got != want {
			t.Errorf("ParseIntegrity(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCipherKeySize(t *testing.T) {
	m, _ := Lookup("aes-xts-plain64", "hmac(sha512)")
	for size, want := range map[int]int{96: 32, 128: 64} {
		got, err := m.CipherKeySize(size)
		if err != nil || got != want {
			t.Errorf("CipherKeySize(%d) = %d, %v, want %d", size, got, err, want)
		}
	}
	for _, size := range []int{0, 64, 112, 160} {
		if _, err := m.CipherKeySize(size); !errors.Is(err, errs.ErrInvalidArgument) {
			t.Errorf("CipherKeySize(%d) = %v, want ErrInvalidArgument", size, err)
		}
	}
}

// TestRequireFIPS: FIPS mode admits the approved combinations and refuses the
// rest with ErrNotApproved; it never substitutes one.
func TestRequireFIPS(t *testing.T) {
	m, _ := Lookup(DefaultEncryption, DefaultIntegrity)
	for _, n := range []int{32, 64} {
		if err := m.RequireFIPS(true, n); err != nil {
			t.Errorf("RequireFIPS(on, %d) = %v", n, err)
		}
	}
	unapproved := m
	unapproved.FIPSCipherKeySizes = nil
	if err := unapproved.RequireFIPS(true, 64); !errors.Is(err, fips.ErrNotApproved) {
		t.Errorf("unapproved mode in FIPS mode = %v, want ErrNotApproved", err)
	}
	if err := unapproved.RequireFIPS(false, 64); err != nil {
		t.Errorf("unapproved mode outside FIPS mode = %v", err)
	}
	if err := m.RequireFIPS(true, 48); !errors.Is(err, fips.ErrNotApproved) {
		t.Errorf("AES-192-XTS in FIPS mode = %v, want ErrNotApproved", err)
	}
}

func segmentFrom(t *testing.T, raw string) *header.Segment {
	t.Helper()
	var s header.Segment
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		t.Fatal(err)
	}
	return &s
}

const segmentPrefix = `{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096`

func TestFromSegment(t *testing.T) {
	cryptsetup := segmentFrom(t, segmentPrefix+`,"integrity":{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none"}}`)
	m, n, ok, err := FromSegment(cryptsetup, 96)
	if err != nil || !ok || n != 64 || m.Integrity != "hmac(sha256)" {
		t.Fatalf("FromSegment(cryptsetup segment) = %s, %d, %v, %v", m.Integrity, n, ok, err)
	}
	if _, _, ok, err := FromSegment(segmentFrom(t, segmentPrefix+`}`), 64); ok || err != nil {
		t.Errorf("plain segment: ok %v, err %v; want not authenticated", ok, err)
	}
	for name, tt := range map[string]struct {
		raw  string
		size int
		kind error
	}{
		"journal encryption": {`,"integrity":{"type":"hmac(sha256)","journal_encryption":"cbc(aes)","journal_integrity":"none"}}`, 96, device.ErrUnsupported},
		"journal integrity":  {`,"integrity":{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"hmac(sha256)"}}`, 96, device.ErrUnsupported},
		"unknown tag":        {`,"integrity":{"type":"crc32c","journal_encryption":"none","journal_integrity":"none"}}`, 96, device.ErrUnsupported},
		"wrong key_size":     {`,"integrity":{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none","key_size":64}}`, 96, device.ErrUnsupported},
		"wrong key length":   {`,"integrity":{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none"}}`, 80, errs.ErrInvalidHeader},
		"not an object":      {`,"integrity":"hmac(sha256)"}`, 96, errs.ErrInvalidHeader},
	} {
		if _, _, _, err := FromSegment(segmentFrom(t, segmentPrefix+tt.raw), tt.size); !errors.Is(err, tt.kind) {
			t.Errorf("%s: err = %v, want %v", name, err, tt.kind)
		}
	}
	keySize := segmentFrom(t, segmentPrefix+`,"integrity":{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none","key_size":32}}`)
	if _, _, _, err := FromSegment(keySize, 96); err != nil {
		t.Errorf("key_size equal to the mode's: %v", err)
	}
}

// TestRecordMatchesCryptsetup: the segment members Record writes encode as
// cryptsetup writes them, and read back to the same mode.
func TestRecordMatchesCryptsetup(t *testing.T) {
	m, _ := Lookup(DefaultEncryption, DefaultIntegrity)
	s := segmentFrom(t, `{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-cbc-plain","sector_size":4096}`)
	m.Record(s)
	out, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"encryption":"aes-xts-plain64"`, `"integrity":{"type":"hmac(sha256)","journal_encryption":"none","journal_integrity":"none"}`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("recorded segment %s lacks %s", out, want)
		}
	}
	if got, _, ok, err := FromSegment(s, 96); err != nil || !ok || got.Integrity != m.Integrity {
		t.Errorf("recorded segment reads back as %v, %v, %v", got.Integrity, ok, err)
	}
}

func superblock(tag uint16, provided uint64, flags uint32, log2Sectors uint8) []byte {
	b := make([]byte, SuperblockSize)
	copy(b, "integrt\x00")
	b[8] = 5
	b[9] = 15
	binary.LittleEndian.PutUint16(b[10:], tag)
	binary.LittleEndian.PutUint32(b[12:], 1)
	binary.LittleEndian.PutUint64(b[16:], provided)
	binary.LittleEndian.PutUint32(b[24:], flags)
	b[28] = log2Sectors
	return b
}

func TestParseSuperblock(t *testing.T) {
	sb, err := ParseSuperblock(superblock(32, 1<<20, flagFixedPadding, 3))
	if err != nil {
		t.Fatal(err)
	}
	want := Superblock{Version: 5, TagSize: 32, JournalSections: 1, ProvidedDataSectors: 1 << 20, Flags: flagFixedPadding, BlockSize: 4096}
	if sb != want || !sb.FixedPadding() {
		t.Fatalf("ParseSuperblock = %+v, want %+v", sb, want)
	}
	m, _ := Lookup(DefaultEncryption, DefaultIntegrity)
	if err := sb.Check(m, 4096); err != nil {
		t.Errorf("Check: %v", err)
	}

	for name, b := range map[string][]byte{
		"short":       make([]byte, 100),
		"no magic":    make([]byte, SuperblockSize),
		"block 8 KiB": superblock(32, 1<<20, 0, 4),
	} {
		if _, err := ParseSuperblock(b); !errors.Is(err, errs.ErrInvalidHeader) {
			t.Errorf("%s: ParseSuperblock = %v, want ErrInvalidHeader", name, err)
		}
	}

	for name, tt := range map[string]struct {
		b          []byte
		sectorSize int
	}{
		"tag size":       {superblock(64, 1<<20, 0, 3), 4096},
		"block size":     {superblock(32, 1<<20, 0, 0), 4096},
		"journal mac":    {superblock(32, 1<<20, flagHaveJournalMAC, 3), 4096},
		"inline":         {superblock(32, 1<<20, flagInline, 3), 4096},
		"recalculating":  {superblock(32, 1<<20, flagRecalculating, 3), 4096},
		"internal hmac":  {superblock(32, 1<<20, flagFixedHMAC, 3), 4096},
		"empty":          {superblock(32, 0, 0, 3), 4096},
		"partial sector": {superblock(32, 1<<20+1, 0, 3), 4096},
	} {
		sb, err := ParseSuperblock(tt.b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := sb.Check(m, tt.sectorSize); !errors.Is(err, errs.ErrInvalidHeader) {
			t.Errorf("%s: Check = %v, want ErrInvalidHeader", name, err)
		}
	}
}

// TestTables: the dm-integrity and dm-crypt tables are the ones cryptsetup
// loads for an authenticated segment.
func TestTables(t *testing.T) {
	m, _ := Lookup(DefaultEncryption, DefaultIntegrity)
	sb, _ := ParseSuperblock(superblock(32, 2048, flagFixedPadding, 3))

	format := FormatTable("8:16", 16<<20, m, 4096)
	if format.Length != 4096 || format.Offset != 16<<20 || format.TagSize != 32 || format.Mode != "J" ||
		!reflect.DeepEqual(format.Features, []string{"block_size:4096", "fix_padding"}) {
		t.Errorf("FormatTable = %+v", format)
	}

	integrity := Table("8:16", 16<<20, sb)
	if integrity.Length != 2048*512 || integrity.Device != "8:16" || integrity.TagSize != 32 ||
		!reflect.DeepEqual(integrity.Features, []string{"block_size:4096", "fix_padding"}) {
		t.Errorf("Table = %+v", integrity)
	}
	sb.Flags = 0
	if got := Table("8:16", 0, sb).Features; !reflect.DeepEqual(got, []string{"block_size:4096"}) {
		t.Errorf("Table without fixed padding: features %v", got)
	}

	crypt := CryptTable("253:4", sb, m, 7, 4096, ":96:logon:cryptsetup:x")
	if crypt.Length != 2048*512 || crypt.BackendDevice != "253:4" || crypt.BackendOffset != 0 ||
		crypt.Encryption != m.KernelCipher || crypt.IVTweak != 7 || crypt.SectorSize != 4096 ||
		crypt.KeyID != ":96:logon:cryptsetup:x" || len(crypt.Key) != 0 ||
		!reflect.DeepEqual(crypt.Flags, []string{"integrity:32:aead"}) {
		t.Errorf("CryptTable = %+v", crypt)
	}
}

func TestModesListsEverySupportedCombination(t *testing.T) {
	want := []string{"aes-xts-plain64/hmac(sha256)", "aes-xts-plain64/hmac(sha512)"}
	if got := Modes(); !reflect.DeepEqual(got, want) {
		t.Errorf("Modes() = %v, want %v", got, want)
	}
}
