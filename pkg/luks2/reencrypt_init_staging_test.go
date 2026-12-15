//go:build !integration

package luks2

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/header"
)

// TestReencryptStartStagesTheNewKeyslots interrupts a start after the first
// new-key keyslot's material is durable, at the second one's area write. The
// header on disk at that point is what a crash would leave: it must still be
// the pre-start header, with no keyslot of a key no segment uses. A start that
// committed each twin slot on its own left such a slot behind.
func TestReencryptStartStagesTheNewKeyslots(t *testing.T) {
	f := newReencFixture(t, 512)
	boom := errors.New("interrupted")
	sys := reencTestSys()
	areas := 0
	var atCrash *header.Metadata
	sys.keyslotWriteStep = func(_ context.Context, _ *keyslotDevice, op string) error {
		if op != "write the keyslot area" {
			return nil
		}
		if areas++; areas < 2 {
			return nil
		}
		_, m, err := readHeaderForTest(f.path)
		if err != nil {
			t.Fatalf("header at the interruption: %v", err)
		}
		atCrash = m
		return boom
	}
	err := f.withDevice(t, sys, func(dev *keyslotDevice) error {
		return reencryptStart(context.Background(), dev, enclaveFrom(t, f.oldKey), enclaveFrom(t, f.newKey),
			[]reencryptRebind{{slot: "0", pass: []byte(reencTestNewPass)}, {slot: "0", pass: []byte(reencTestNewPass + "2")}}, f.params())
	})
	if !errors.Is(err, boom) {
		t.Fatalf("start: %v, want the interruption", err)
	}
	if atCrash == nil {
		t.Fatal("the second keyslot area was never written")
	}
	_, after, err := readHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string]*header.Metadata{"at the interruption": atCrash, "after the failed start": after} {
		if _, in, err := m.ReencryptState(); err != nil || in {
			t.Fatalf("header %s is in reencryption (%v)", name, err)
		}
		if len(m.Keyslots) != 1 || m.Keyslots["0"] == nil || len(m.Digests) != 1 {
			t.Fatalf("header %s: keyslots %v, %d digests; want keyslot 0 and its digest only", name, keys(m.Keyslots), len(m.Digests))
		}
	}
	// The interrupted volume starts cleanly and finishes.
	if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
		t.Fatalf("start after the interruption: %v", err)
	}
	if err := f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey); err != nil {
		t.Fatalf("run: %v", err)
	}
	f.checkDone(t)
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
