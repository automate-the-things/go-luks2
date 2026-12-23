//go:build !integration

package luks2

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
)

// atomicUnitSys is reencTestSys on a device that writes unit bytes atomically.
func atomicUnitSys(unit uint64) volumeSys {
	sys := reencTestSys()
	sys.atomicWriteUnit = func(*os.File) (uint64, error) { return unit, nil }
	return sys
}

// TestReencryptChecksumRefusedWhereASectorCanTear: with 4096-byte encryption
// sectors on a device that writes 512 bytes atomically, a crash can tear one
// checksum block into old and new ciphertext, which checksum recovery would
// commit as wholly new. An explicit checksum is refused before any write.
func TestReencryptChecksumRefusedWhereASectorCanTear(t *testing.T) {
	f := rotFixture(t, 4096)
	before, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	v := rotOpen(t, f.path, atomicUnitSys(512))
	_, err = v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Resilience: ReencryptResilienceChecksum, Keyslots: rotSlot0(t)})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("checksum over a tearable 4096-byte sector: %v, want ErrUnsupported", err)
	}
	after, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the refused rotation changed the volume")
	}
}

// TestReencryptChecksumRefusedOnTheProductionWritePath: the run writes the
// hot zone with an ordinary buffered write, which guarantees no atomic unit
// even for a 512-byte sector on a 512-byte device, so a fresh checksum run
// is refused before any write; journal is the safe choice.
func TestReencryptChecksumRefusedOnTheProductionWritePath(t *testing.T) {
	f := rotFixture(t, 512)
	before, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	sys := reencTestSys()
	sys.atomicWriteUnit = defaultVolumeSys().atomicWriteUnit
	v := rotOpen(t, f.path, sys)
	_, err = v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Resilience: ReencryptResilienceChecksum, Keyslots: rotSlot0(t)})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("fresh checksum run on the production write path: %v, want ErrUnsupported", err)
	}
	after, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the refused rotation changed the volume")
	}
}

// TestReencryptDefaultResilienceIsJournal: an empty Resilience picks journal
// on every device, as a logical sector size does not establish that a
// sector is written untorn across a power cut.
func TestReencryptDefaultResilienceIsJournal(t *testing.T) {
	for _, unit := range []uint64{512, 4096} {
		f := rotFixture(t, 4096)
		v := rotOpen(t, f.path, atomicUnitSys(unit))
		var got string
		nk, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Keyslots: rotSlot0(t),
			Progress: func(ReencryptProgress) {
				if got != "" {
					return
				}
				_, m, err := readHeaderForTest(f.path)
				if err != nil {
					t.Errorf("header mid-run: %v", err)
					return
				}
				if st, in, err := m.ReencryptState(); err == nil && in {
					got = st.Keyslot.Resilience
				}
			}})
		if err != nil {
			t.Fatalf("Reencrypt on a %d-byte logical sector: %v", unit, err)
		}
		rotCheck(t, f, rotKeyBytes(t, nk), conformancePassphrase)
		nk.Destroy()
		if got != ReencryptResilienceJournal {
			t.Fatalf("default resilience on a %d-byte logical sector = %q, want journal", unit, got)
		}
	}
}

// TestResumeReencryptChecksumRefusedWhereABlockCanTear resumes a checksum
// run, started where the device wrote 4096 bytes atomically, on a device that
// writes 512 bytes at a time, after a crash left one checksum block torn:
// its first 512 bytes still old ciphertext, the rest new. Checksum recovery
// would read the mismatching block as wholly new and commit it corrupted, so
// the resume is refused before it recovers or writes anything.
func TestResumeReencryptChecksumRefusedWhereABlockCanTear(t *testing.T) {
	f := rotFixture(t, 4096)
	old := f.side(t, "0")
	oldPos := reencTestPos(t, old.offset)
	oldData := f.raw(t, oldPos, len(f.plain))
	const zone = 1
	sys := crashSys("write the post-zone header", zone)
	v := rotOpen(t, f.path, sys)
	_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Resilience: ReencryptResilienceChecksum, Keyslots: rotSlot0(t)})
	if !errors.Is(err, errReencTestCrash) {
		t.Fatalf("Reencrypt: %v, want the injected crash", err)
	}
	at := int64(zone) * int64(f.zone)
	img, err := os.OpenFile(f.path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := img.WriteAt(oldData[at:at+512], oldPos+at); err != nil {
		t.Fatal(err)
	}
	if err := img.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	v2 := rotOpen(t, f.path, atomicUnitSys(512))
	if _, err := v2.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("ResumeReencrypt of 4096-byte checksum blocks on a 512-byte atomic unit: %v, want ErrUnsupported", err)
	}
	after, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the refused resume changed the volume")
	}
}
