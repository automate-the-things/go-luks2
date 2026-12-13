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

// TestReencryptDefaultResilienceFollowsTheAtomicUnit: an empty Resilience
// picks journal where a sector can tear and checksum where it cannot.
func TestReencryptDefaultResilienceFollowsTheAtomicUnit(t *testing.T) {
	for _, tc := range []struct {
		unit uint64
		want string
	}{{512, ReencryptResilienceJournal}, {4096, ReencryptResilienceChecksum}} {
		f := rotFixture(t, 4096)
		v := rotOpen(t, f.path, atomicUnitSys(tc.unit))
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
			t.Fatalf("Reencrypt on a %d-byte atomic unit: %v", tc.unit, err)
		}
		rotCheck(t, f, rotKeyBytes(t, nk), conformancePassphrase)
		nk.Destroy()
		if got != tc.want {
			t.Fatalf("default resilience on a %d-byte atomic unit = %q, want %q", tc.unit, got, tc.want)
		}
	}
}
