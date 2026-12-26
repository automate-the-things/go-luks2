// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/header"
)

// reencTestHeaderDoc returns the primary header's metadata as a JSON
// document to edit.
func reencTestHeaderDoc(t *testing.T, path string) (*header.BinaryHeader, map[string]any) {
	t.Helper()
	hdr, m, err := readHeaderForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return hdr, doc
}

// reencTestWriteDoc writes doc to both header copies under hdr's sequence
// id plus bump; it reports a document the header area cannot hold.
func reencTestWriteDoc(t *testing.T, path string, hdr *header.BinaryHeader, doc map[string]any, bump uint64) error {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) >= header.HeaderMinSize-4096 {
		return errors.New("the JSON does not fit the header area")
	}
	h := *hdr
	h.SequenceID += bump
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	return header.WriteEncodedHeader(f, &h, raw, header.HeaderMinSize, (*os.File).Sync)
}

// reencTestRegularSegments returns the keys of the non-backup segments.
func reencTestRegularSegments(t *testing.T, doc map[string]any) (map[string]any, []string) {
	t.Helper()
	segs, ok := doc["segments"].(map[string]any)
	if !ok {
		t.Fatal("the header JSON has no segments object")
	}
	var keys []string
	for k, s := range segs {
		seg, _ := s.(map[string]any)
		backup := false
		flags, _ := seg["flags"].([]any)
		for _, fl := range flags {
			if s, _ := fl.(string); strings.HasPrefix(s, "backup-") {
				backup = true
			}
		}
		if !backup {
			keys = append(keys, k)
		}
	}
	return segs, keys
}

// A checksum run imported from a device that guarantees an atomic sector
// write and resumed on one that does not is moved to journal resilience,
// under a new verification digest, before its next zone write; the run
// then completes on that device.
func TestResumeMovesAChecksumRunToJournalOnAnUnsafeDevice(t *testing.T) {
	f := newReencFixture(t, 512)
	if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
		t.Fatalf("start: %v", err)
	}
	noUnit := func(*os.File) (uint64, error) { return 0, nil }
	sys := crashSys("write the hot zone header", 1)
	sys.atomicWriteUnit = noUnit
	if err := f.run(t, context.Background(), sys, f.oldKey, f.newKey); !errors.Is(err, errReencTestCrash) {
		t.Fatalf("run: %v, want the injected crash", err)
	}
	_, m, err := readHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	s, ok, err := m.ReencryptState()
	if err != nil || !ok {
		t.Fatalf("ReencryptState: %v, %v", ok, err)
	}
	if s.Keyslot.Resilience != header.ReencryptResilienceJournal || s.Keyslot.Hash != "" {
		t.Fatalf("resilience %q hash %q after a resume on an unsafe device, want journal", s.Keyslot.Resilience, s.Keyslot.Hash)
	}
	sys = reencTestSys()
	sys.atomicWriteUnit = noUnit
	if err := f.run(t, context.Background(), sys, f.oldKey, f.newKey); err != nil {
		t.Fatalf("resume of the journal run: %v", err)
	}
	f.checkDone(t)
}

// Checksum blocks smaller than an encryption sector: the hot zone is
// resolved a sector at a time, so a zone still holding old ciphertext,
// and one already rewritten, recover to the plaintext.
func TestResumeRecoversSubSectorChecksumBlocks(t *testing.T) {
	for _, op := range []string{"write the hot zone data", "write the post-zone header"} {
		t.Run(op, func(t *testing.T) {
			f := newReencFixtureSized(t, 4096, 512, 2*4096, 5*2*4096)
			if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
				t.Fatalf("start: %v", err)
			}
			if err := f.run(t, context.Background(), crashSys(op, 1), f.oldKey, f.newKey); !errors.Is(err, errReencTestCrash) {
				t.Fatalf("run: %v, want the injected crash", err)
			}
			if err := f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey); err != nil {
				t.Fatalf("resume: %v", err)
			}
			f.checkDone(t)
		})
	}
}

// A done segment of fixed length that the header calls complete but
// that stops short of the data is refused: the rest is old-key data the
// run never wrote. The volume is left as it is.
func TestResumeRefusesAFiniteCompletedSegmentShortOfTheData(t *testing.T) {
	f := newReencFixture(t, 512)
	if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := f.run(t, context.Background(), crashSys("write the hot zone header", 1), f.oldKey, f.newKey); !errors.Is(err, errReencTestCrash) {
		t.Fatalf("run: %v, want the injected crash", err)
	}
	hdr, doc := reencTestHeaderDoc(t, f.path)
	segs, keys := reencTestRegularSegments(t, doc)
	if len(keys) != 2 {
		t.Fatalf("regular segments %q, want the done and the old part", keys)
	}
	off := func(k string) uint64 {
		seg, _ := segs[k].(map[string]any)
		s, _ := seg["offset"].(string)
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	old := keys[0]
	if off(keys[1]) > off(old) {
		old = keys[1]
	}
	// Segment ids stay contiguous: the ids past the dropped one move down.
	gone, err := strconv.Atoi(old)
	if err != nil {
		t.Fatal(err)
	}
	renumber := func(k string) (string, bool) {
		n, err := strconv.Atoi(k)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case n == gone:
			return "", false
		case n > gone:
			return strconv.Itoa(n - 1), true
		}
		return k, true
	}
	next := map[string]any{}
	for k, v := range segs {
		if nk, ok := renumber(k); ok {
			next[nk] = v
		}
	}
	doc["segments"] = next
	digests, _ := doc["digests"].(map[string]any)
	for _, d := range digests {
		dg, _ := d.(map[string]any)
		list, _ := dg["segments"].([]any)
		kept := []any{}
		for _, v := range list {
			if nk, ok := renumber(v.(string)); ok {
				kept = append(kept, nk)
			}
		}
		dg["segments"] = kept
	}
	if err := reencTestWriteDoc(t, f.path, hdr, doc, 0); err != nil {
		t.Fatal(err)
	}
	before := readFileBytes(t, f.path)
	if err := f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey); !errors.Is(err, ErrInvalidHeader) || !strings.Contains(err.Error(), "a completed reencryption of") {
		t.Fatalf("resume over a short completed segment: %v, want ErrInvalidHeader", err)
	}
	if !bytes.Equal(before, readFileBytes(t, f.path)) {
		t.Fatal("the refused resume changed the volume")
	}
}

// A newer header copy whose progress the run refuses does not overwrite
// the stale copy: progress is checked before any copy is repaired.
func TestResumeRefusesBadProgressBeforeRepairingTheStaleCopy(t *testing.T) {
	f := newReencFixture(t, 512)
	if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := f.run(t, context.Background(), crashSys("write the hot zone data", 1), f.oldKey, f.newKey); !errors.Is(err, errReencTestCrash) {
		t.Fatalf("run: %v, want the simulated crash", err)
	}
	secondary, _, err := readSecondaryHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	area := int64(secondary.HeaderOffset) // #nosec G115 -- a legal header area size
	stale := readAreaBytes(t, f.path, area, area)
	reencTestResizeHotzone(t, f.path, 1<<20)
	hdr, doc := reencTestHeaderDoc(t, f.path)
	if err := reencTestWriteDoc(t, f.path, hdr, doc, 1); err != nil {
		t.Fatal(err)
	}
	writeBytesAt(t, f.path, area, stale)
	before := readFileBytes(t, f.path)
	if err := f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("resume over an out-of-range hot zone: %v, want ErrInvalidHeader", err)
	}
	if !bytes.Equal(before, readFileBytes(t, f.path)) {
		t.Fatal("the refused resume repaired the stale header copy")
	}
}

// reencTestFillHeader pads the header with a token to the largest JSON
// the run can still encode, so a checkpoint one segment longer cannot fit.
func reencTestFillHeader(t *testing.T, path string) {
	t.Helper()
	reencTestFillHeaderFor(t, path, func(_ *header.BinaryHeader, m *header.Metadata) (*header.Metadata, error) { return m, nil })
}

// reencTestFillHeaderFor is reencTestFillHeader for the metadata of derives
// from the header's: the padding is the longest with which that one encodes.
func reencTestFillHeaderFor(t *testing.T, path string, of func(*header.BinaryHeader, *header.Metadata) (*header.Metadata, error)) {
	t.Helper()
	hdr, doc := reencTestHeaderDoc(t, path)
	tokens, _ := doc["tokens"].(map[string]any)
	if tokens == nil {
		tokens = map[string]any{}
		doc["tokens"] = tokens
	}
	pad := func(n int) {
		tokens["9"] = map[string]any{"type": "x-pad", "keyslots": []any{}, "pad": strings.Repeat("p", n)}
		if err := reencTestWriteDoc(t, path, hdr, doc, 0); err != nil {
			t.Fatal(err)
		}
	}
	pad(1)
	h, m, err := readHeaderForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	// The padding is found in memory; only the result is written.
	fits := func(n int) bool {
		var p header.Metadata
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		raw = bytes.Replace(raw, []byte(`"pad":"p"`), []byte(`"pad":"`+strings.Repeat("p", n)+`"`), 1)
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		out, err := of(h, &p)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = encodeReencryptHeader(h, out)
		return err == nil
	}
	n := sort.Search(int(header.HeaderMinSize), func(n int) bool { return !fits(n + 1) })
	if n == 0 || !fits(n) {
		t.Fatal("no padding fits the header")
	}
	pad(n)
}

// A resume whose next checkpoint cannot fit the header's JSON area is
// refused before the mapping is suspended, and the volume is left as it
// is.
func TestResumeRefusesACheckpointTooLargeBeforeSuspending(t *testing.T) {
	f := rotFixture(t, 512)
	first := &fakeLive{}
	first.install(t)
	v := rotOpen(t, f.path, onlineSys(crashSys("write the hot zone header", 1)))
	if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Keyslots: rotSlot0(t), Mapping: "vol"}); !errors.Is(err, errReencTestCrash) {
		t.Fatalf("Reencrypt: %v, want the injected crash", err)
	}
	reencTestFillHeader(t, f.path)
	before := readFileBytes(t, f.path)
	again := &fakeLive{}
	again.install(t)
	v2 := rotOpen(t, f.path, onlineSys(reencTestSys()))
	_, err := v2.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{Mapping: "vol"})
	if err == nil || !strings.Contains(err.Error(), "does not fit the header's JSON area") {
		t.Fatalf("ResumeReencrypt with no room for a checkpoint: %v", err)
	}
	if len(again.calls) != 0 {
		t.Fatalf("live calls %+v before the refusal, want none", again.calls)
	}
	if !bytes.Equal(before, readFileBytes(t, f.path)) {
		t.Fatal("the refused resume changed the volume")
	}
}
