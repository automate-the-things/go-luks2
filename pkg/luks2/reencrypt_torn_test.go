//go:build !integration

package luks2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/header"
)

// cryptsetupGeometryFixture is the geometry cryptsetup records on a device
// of 512-byte logical sectors: 512-byte encryption sectors and checksum
// resilience over 4096-byte blocks, on a device that writes 512 bytes at a
// time.
func cryptsetupGeometryFixture(t *testing.T) *reencFixture {
	t.Helper()
	f := newReencFixtureSized(t, 512, 4096, 2*4096, 5*2*4096)
	if err := f.start(t, atomicUnitSys(512), f.oldKey, f.newKey, f.params()); err != nil {
		t.Fatalf("start: %v", err)
	}
	return f
}

// TestResumeChecksumBlocksOverSmallerSectors: an init-only run (as
// cryptsetup reencrypt --init-only leaves it) whose checksum block is larger
// than the device's atomic write unit runs to the end.
func TestResumeChecksumBlocksOverSmallerSectors(t *testing.T) {
	f := cryptsetupGeometryFixture(t)
	if err := f.run(t, context.Background(), atomicUnitSys(512), f.oldKey, f.newKey); err != nil {
		t.Fatalf("run: %v", err)
	}
	f.checkDone(t)
}

// tornGeometryRun crashes a run of the cryptsetup geometry just before the
// post-zone header of zone 1, after the zone's data was written, and returns
// the image offset of zone 1 and the old ciphertext of the whole data area.
func tornGeometryRun(t *testing.T) (*reencFixture, int64, []byte) {
	t.Helper()
	f := newReencFixtureSized(t, 512, 4096, 2*4096, 5*2*4096)
	old := f.side(t, "0")
	oldPos := reencTestPos(t, old.offset)
	oldData := f.raw(t, oldPos, len(f.plain))
	if err := f.start(t, atomicUnitSys(512), f.oldKey, f.newKey, f.params()); err != nil {
		t.Fatalf("start: %v", err)
	}
	sys := crashSys("write the post-zone header", 1)
	sys.atomicWriteUnit = func(*os.File) (uint64, error) { return 512, nil }
	if err := f.run(t, context.Background(), sys, f.oldKey, f.newKey); !errors.Is(err, errReencTestCrash) {
		t.Fatalf("run: %v, want the injected crash", err)
	}
	return f, oldPos, oldData
}

func writeImage(t *testing.T, path string, b []byte, at int64) {
	t.Helper()
	img, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := img.WriteAt(b, at); err != nil {
		t.Fatal(err)
	}
	if err := img.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestResumeRecoversABlockTornAtSectors: a power cut tore checksum blocks of
// the hot zone at 512-byte sectors, leaving some sectors old ciphertext and
// the rest new. Reading a mismatching block as wholly new would decrypt the
// old sectors with the new key and commit them corrupted; recovery confirms
// each sector's side against the checksum and brings every byte back.
func TestResumeRecoversABlockTornAtSectors(t *testing.T) {
	f, oldPos, oldData := tornGeometryRun(t)
	zone := int64(f.zone)
	// Block 0 of the zone: its first sector old. Block 1: sectors 3 and 6.
	for _, at := range []int64{zone, zone + 4096 + 3*512, zone + 4096 + 6*512} {
		writeImage(t, f.path, oldData[at:at+512], oldPos+at)
	}
	if err := f.run(t, context.Background(), atomicUnitSys(512), f.oldKey, f.newKey); err != nil {
		t.Fatalf("resume: %v", err)
	}
	f.checkDone(t)
}

// TestResumeRefusesABlockNothingConfirms: a hot zone block that matches its
// checksum as old, as new and as no sector-wise mix of the two is refused
// before anything is written.
func TestResumeRefusesABlockNothingConfirms(t *testing.T) {
	f, oldPos, oldData := tornGeometryRun(t)
	at := int64(f.zone) + 4096 + 100
	// Half a sector old: a write torn inside a sector, which no sector-wise
	// mix explains.
	writeImage(t, f.path, oldData[at:at+256], oldPos+at)
	before, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.run(t, context.Background(), atomicUnitSys(512), f.oldKey, f.newKey); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("resume over an unconfirmed block: %v, want ErrUnsupported", err)
	}
	after, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the refused resume changed the volume")
	}
}

// damageOldSlot binds keyslot 9, a copy of keyslot 0 nothing opens, to the
// old digest with the area at offset of size bytes.
func damageOldSlot(t *testing.T, path, offset, size string) {
	t.Helper()
	hdr, m, err := readHeaderForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range m.Digests {
		if slices.Contains(d.Keyslots, "0") {
			d.Keyslots = append(d.Keyslots, "9")
		}
	}
	unused, area := *m.Keyslots["0"], *m.Keyslots["0"].Area
	area.Offset, area.Size = offset, size
	unused.Area = &area
	m.Keyslots["9"] = &unused
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if err := reencTestWriteDoc(t, path, hdr, doc, 1); err != nil {
		t.Fatal(err)
	}
}

// TestRotationRefusesAnOldKeyslotItMustNotWipe: the run wipes the area of
// every keyslot of the old key when it finishes. An unused one whose damaged
// geometry names bytes outside the keyslots area, a surviving keyslot or the
// run's own area is refused before the first write of a resume and of a
// fresh run, with the volume and the mapping as they were.
func TestRotationRefusesAnOldKeyslotItMustNotWipe(t *testing.T) {
	survivor := func(t *testing.T, m *header.Metadata) (string, string) {
		for id, ks := range m.Keyslots {
			if id != "0" && ks.Type == "luks2" {
				return ks.Area.Offset, ks.Area.Size
			}
		}
		t.Fatal("no keyslot of the new key")
		return "", ""
	}
	for name, tc := range map[string]struct {
		area  func(*testing.T, *header.Metadata) (string, string)
		fresh bool // the damage also reaches a run not yet started
	}{
		"the data": {func(_ *testing.T, m *header.Metadata) (string, string) {
			return m.Segments["0"].Offset, "4096"
		}, true},
		"a header copy": {func(*testing.T, *header.Metadata) (string, string) { return "0", "4096" }, true},
		"past the keyslots area": {func(_ *testing.T, m *header.Metadata) (string, string) {
			return m.Keyslots["0"].Area.Offset, "99999999"
		}, true},
		"not a number":        {func(*testing.T, *header.Metadata) (string, string) { return "x", "4096" }, true},
		"a surviving keyslot": {survivor, false},
		"the run's own area": {func(t *testing.T, m *header.Metadata) (string, string) {
			s, _, err := m.ReencryptState()
			if err != nil {
				t.Fatal(err)
			}
			return m.Keyslots[s.KeyslotID].Area.Offset, "4096"
		}, false},
	} {
		check := func(t *testing.T, f *reencFixture, live *fakeLive, run func() error) {
			t.Helper()
			before := readFileBytes(t, f.path)
			err := run()
			if err == nil || !strings.Contains(err.Error(), "keyslot 9") {
				t.Errorf("run: %v, want keyslot 9 refused", err)
			}
			if len(live.calls) != 0 || live.opened != 0 {
				t.Errorf("mapping opened %d times, calls %v, before the refusal", live.opened, live.calls)
			}
			if !bytes.Equal(before, readFileBytes(t, f.path)) {
				t.Error("the refused run changed the volume")
			}
		}
		for _, online := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/resume/online=%v", name, online), func(t *testing.T) {
				f := newReencFixture(t, 512)
				f.crashAt(t, f.journalParams(), "write the hot zone data", 1)
				_, m, err := readHeaderForTest(f.path)
				if err != nil {
					t.Fatal(err)
				}
				offset, size := tc.area(t, m)
				damageOldSlot(t, f.path, offset, size)
				live := &fakeLive{}
				live.install(t)
				check(t, f, live, func() error {
					if online {
						return f.runOnline(t, reencTestSys())
					}
					return f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey)
				})
			})
		}
		if !tc.fresh {
			continue
		}
		t.Run(name+"/fresh", func(t *testing.T) {
			f := newReencFixture(t, 512)
			_, m, err := readHeaderForTest(f.path)
			if err != nil {
				t.Fatal(err)
			}
			offset, size := tc.area(t, m)
			damageOldSlot(t, f.path, offset, size)
			check(t, f, &fakeLive{}, func() error {
				return f.start(t, reencTestSys(), f.oldKey, f.newKey, f.journalParams())
			})
		})
	}
}
