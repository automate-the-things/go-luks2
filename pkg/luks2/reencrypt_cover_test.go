package luks2

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/internal/header"
)

func TestReencryptChecksumHash(t *testing.T) {
	for name, size := range map[string]int{"sha256": 32, "sha384": 48, "sha512": 64} {
		h, err := reencryptChecksumHash(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := h().Size(); got != size {
			t.Fatalf("%s: size %d, want %d", name, got, size)
		}
	}
	if _, err := reencryptChecksumHash("sha1"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("sha1: %v, want ErrUnsupported", err)
	}
}

func reencCoverSegment() *header.Segment {
	return &header.Segment{Type: "crypt", Offset: "16777216", Size: "dynamic", IVTweak: "0", Encryption: "aes-xts-plain64", SectorSize: 512}
}

func TestReencryptSideOfRefusals(t *testing.T) {
	sys := reencTestSys()
	cases := map[string]struct {
		mutate func(*header.Segment)
		want   error
	}{
		"linear":       {func(s *header.Segment) { s.Type = "linear" }, ErrUnsupported},
		"serpent":      {func(s *header.Segment) { s.Encryption = "serpent-xts-plain64" }, ErrUnsupported},
		"bad offset":   {func(s *header.Segment) { s.Offset = "x" }, ErrInvalidHeader},
		"huge offset":  {func(s *header.Segment) { s.Offset = strconv.FormatUint(math.MaxUint64, 10) }, ErrInvalidHeader},
		"bad iv tweak": {func(s *header.Segment) { s.IVTweak = "-1" }, ErrInvalidHeader},
		"small sector": {func(s *header.Segment) { s.SectorSize = 256 }, ErrInvalidHeader},
		"large sector": {func(s *header.Segment) { s.SectorSize = 8192 }, ErrInvalidHeader},
		"odd sector":   {func(s *header.Segment) { s.SectorSize = 1536 }, ErrInvalidHeader},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			seg := reencCoverSegment()
			c.mutate(seg)
			m := &header.Metadata{Segments: map[string]*header.Segment{"0": seg}}
			if _, err := reencryptSideOf(m, "0", sys); !errors.Is(err, c.want) {
				t.Fatalf("side: %v, want %v", err, c.want)
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		m := &header.Metadata{Segments: map[string]*header.Segment{}}
		if _, err := reencryptSideOf(m, "0", sys); !errors.Is(err, ErrInvalidHeader) {
			t.Fatalf("side: %v, want ErrInvalidHeader", err)
		}
	})
	t.Run("valid", func(t *testing.T) {
		seg := reencCoverSegment()
		seg.SectorSize = 4096
		seg.IVTweak = "8"
		m := &header.Metadata{Segments: map[string]*header.Segment{"0": seg}}
		side, err := reencryptSideOf(m, "0", sys)
		if err != nil {
			t.Fatal(err)
		}
		if side.offset != 16<<20 || side.ivTweak != 8 || side.sectorBytes != 4096 {
			t.Fatalf("side %+v", side)
		}
	})
}

func TestReencryptFileOffset(t *testing.T) {
	if got, err := reencryptFileOffset(42); err != nil || got != 42 {
		t.Fatalf("42: %d, %v", got, err)
	}
	if _, err := reencryptFileOffset(math.MaxInt64 + 1); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("past MaxInt64: %v, want ErrInvalidHeader", err)
	}
}

func TestReencryptDataSize(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "img"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := f.Truncate(1 << 20); err != nil {
		t.Fatal(err)
	}
	seg := reencCoverSegment()
	if got, err := reencryptDataSize(f, seg, 4096); err != nil || got != 1<<20-4096 {
		t.Fatalf("dynamic: %d, %v", got, err)
	}
	if _, err := reencryptDataSize(f, seg, 2<<20); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("offset past the end: %v, want ErrInvalidHeader", err)
	}
	seg.Size = "65536"
	if got, err := reencryptDataSize(f, seg, 4096); err != nil || got != 65536 {
		t.Fatalf("static: %d, %v", got, err)
	}
	seg.Size = "big"
	if _, err := reencryptDataSize(f, seg, 4096); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("bad size: %v, want ErrInvalidHeader", err)
	}
	seg.Size = strconv.FormatUint(math.MaxInt64, 10)
	if _, err := reencryptDataSize(f, seg, 4096); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("size past MaxInt64: %v, want ErrInvalidHeader", err)
	}
	closed, err := os.Create(filepath.Join(t.TempDir(), "closed"))
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	if _, err := reencryptDataSize(closed, reencCoverSegment(), 0); !errors.Is(err, ErrIO) {
		t.Fatalf("closed file: %v, want ErrIO", err)
	}
}

func TestReencryptFromMediumErrors(t *testing.T) {
	boom := errors.New("boom")
	sys := reencTestSys()
	sys.syncDevice = func(*os.File) error { return boom }
	if err := reencryptFromMedium(&keyslotDevice{sys: sys}); !errors.Is(err, ErrIO) || !errors.Is(err, boom) {
		t.Fatalf("sync: %v, want ErrIO wrapping boom", err)
	}
	sys = reencTestSys()
	sys.syncDevice = func(*os.File) error { return nil }
	sys.dropDeviceCache = func(*os.File) error { return boom }
	if err := reencryptFromMedium(&keyslotDevice{sys: sys}); !errors.Is(err, ErrIO) || !errors.Is(err, boom) {
		t.Fatalf("drop: %v, want ErrIO wrapping boom", err)
	}
}

// reencCoverState is a minimal checksum-resilience reencryption state over
// metadata with a reencrypt keyslot "1" and backup segments "1" and "2".
func reencCoverState() (*header.Metadata, *header.ReencryptState) {
	m := &header.Metadata{
		Keyslots: map[string]*header.Keyslot{
			"1": {Type: "reencrypt", Area: &header.KeyslotArea{Type: header.ReencryptResilienceChecksum, Offset: "32768", Size: "131072"}},
		},
		Segments: map[string]*header.Segment{
			"0": reencCoverSegment(),
			"1": reencCoverSegment(),
			"2": reencCoverSegment(),
		},
		Digests: map[string]*header.Digest{},
	}
	s := &header.ReencryptState{
		Version:        2,
		KeyslotID:      "1",
		Keyslot:        header.ReencryptKeyslot{Mode: header.ReencryptModeReencrypt, Direction: header.ReencryptDirectionForward, Resilience: header.ReencryptResilienceChecksum, Hash: "sha256", SectorSize: 512},
		BackupPrevious: "1",
		BackupFinal:    "2",
	}
	return m, s
}

func TestReencryptVerificationMetadataRefusals(t *testing.T) {
	if m, s := reencCoverState(); true {
		if _, err := reencryptVerificationMetadata(m, s); err != nil {
			t.Fatalf("valid: %v", err)
		}
	}
	cases := map[string]struct {
		mutate func(*header.Metadata, *header.ReencryptState)
		want   error
	}{
		"no keyslot": {func(m *header.Metadata, s *header.ReencryptState) { s.KeyslotID = "9" }, ErrInvalidHeader},
		"no area":    {func(m *header.Metadata, s *header.ReencryptState) { m.Keyslots["1"].Area = nil }, ErrInvalidHeader},
		"datashift": {func(m *header.Metadata, s *header.ReencryptState) {
			s.Keyslot.Resilience = header.ReencryptResilienceDatashift
		}, ErrUnsupported},
		"area type mismatch": {func(m *header.Metadata, s *header.ReencryptState) { m.Keyslots["1"].Area.Type = "journal" }, ErrInvalidHeader},
		"empty mode":         {func(m *header.Metadata, s *header.ReencryptState) { s.Keyslot.Mode = "" }, ErrInvalidHeader},
		"bad area offset":    {func(m *header.Metadata, s *header.ReencryptState) { m.Keyslots["1"].Area.Offset = "x" }, ErrInvalidHeader},
		"empty hash":         {func(m *header.Metadata, s *header.ReencryptState) { s.Keyslot.Hash = "" }, ErrInvalidHeader},
		"missing backup":     {func(m *header.Metadata, s *header.ReencryptState) { delete(m.Segments, "2") }, ErrInvalidHeader},
		"empty seg type":     {func(m *header.Metadata, s *header.ReencryptState) { m.Segments["1"].Type = "" }, ErrInvalidHeader},
		"bad seg offset":     {func(m *header.Metadata, s *header.ReencryptState) { m.Segments["1"].Offset = "x" }, ErrInvalidHeader},
		"bad seg size":       {func(m *header.Metadata, s *header.ReencryptState) { m.Segments["1"].Size = "x" }, ErrInvalidHeader},
		"bad seg tweak":      {func(m *header.Metadata, s *header.ReencryptState) { m.Segments["1"].IVTweak = "x" }, ErrInvalidHeader},
		"empty seg cipher":   {func(m *header.Metadata, s *header.ReencryptState) { m.Segments["1"].Encryption = "" }, ErrInvalidHeader},
		"negative sector":    {func(m *header.Metadata, s *header.ReencryptState) { m.Segments["1"].SectorSize = -1 }, ErrInvalidHeader},
		"other seg type":     {func(m *header.Metadata, s *header.ReencryptState) { m.Segments["1"].Type = "zero" }, ErrInvalidHeader},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			m, s := reencCoverState()
			c.mutate(m, s)
			if _, err := reencryptVerificationMetadata(m, s); !errors.Is(err, c.want) {
				t.Fatalf("metadata: %v, want %v", err, c.want)
			}
		})
	}
	t.Run("linear and static backups", func(t *testing.T) {
		m, s := reencCoverState()
		m.Segments["1"].Type = "linear"
		m.Segments["2"].Size = "1048576"
		s.BackupMoved = "0"
		if _, err := reencryptVerificationMetadata(m, s); err != nil {
			t.Fatalf("metadata: %v", err)
		}
	})
}

func TestReencryptVerificationDigestRefusals(t *testing.T) {
	key, err := enclave.NewMemoryCopy(bytes.Repeat([]byte{1}, 64))
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := enclave.NewMemoryCopy(bytes.Repeat([]byte{2}, 64))
	if err != nil {
		t.Fatal(err)
	}
	sys := reencTestSys()
	m, s := reencCoverState()
	s.VerificationDigest = ""
	if err := reencryptDigestVerify(m, s, key, newKey, sys); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("no digest: %v, want ErrUnsupported", err)
	}
	s.VerificationDigest = "1"
	s.Keyslot.Mode = ""
	if err := reencryptDigestVerify(m, s, key, newKey, sys); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("bad metadata: %v, want ErrInvalidHeader", err)
	}
	for _, v := range []int{0, 0xd0} {
		s.Version = v
		if _, err := reencryptVerificationData(m, s, key, newKey); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("version %d: %v, want ErrUnsupported", v, err)
		}
	}
}

func TestSegmentIsBackupAndEncryption(t *testing.T) {
	m := &header.Metadata{Segments: map[string]*header.Segment{"0": reencCoverSegment()}}
	if segmentIsBackup(m, "0") {
		t.Fatal("a volume not in reencryption has a backup segment")
	}
	if got := segmentEncryption(m, "0"); got != "aes-xts-plain64" {
		t.Fatalf("encryption %q", got)
	}
	if got := segmentEncryption(m, "7"); got != "" {
		t.Fatalf("missing segment encryption %q", got)
	}
}
