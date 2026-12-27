// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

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

// A resume that cannot go on is refused with both header copies and the data
// as they were, and a hot zone is recovered however often it is interrupted.

// runOnline is run with the mapping "vol" of the installed driver.
func (f *reencFixture) runOnline(t *testing.T, sys volumeSys) error {
	t.Helper()
	unit := sys.atomicWriteUnit
	sys = onlineSys(sys)
	sys.atomicWriteUnit = unit
	return f.withDevice(t, sys, func(dev *keyslotDevice) error {
		return reencryptRun(context.Background(), dev, enclaveFrom(t, f.oldKey), enclaveFrom(t, f.newKey),
			reencryptRunOptions{maxHotzone: f.zone, mapping: "vol"})
	})
}

// crashAt starts the run of f with p and stops it before write n named op.
func (f *reencFixture) crashAt(t *testing.T, p header.ReencryptInitParams, op string, n int) {
	t.Helper()
	if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, p); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := f.run(t, context.Background(), crashSys(op, n), f.oldKey, f.newKey); !errors.Is(err, errReencTestCrash) {
		t.Fatalf("run: %v, want the injected crash", err)
	}
}

// reencTestStaleSecondary leaves the secondary header copy one update behind.
func reencTestStaleSecondary(t *testing.T, path string) {
	t.Helper()
	secondary, _, err := readSecondaryHeaderForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	area := int64(secondary.HeaderOffset) // #nosec G115 -- a legal header area size
	stale := readAreaBytes(t, path, area, area)
	hdr, doc := reencTestHeaderDoc(t, path)
	if err := reencTestWriteDoc(t, path, hdr, doc, 1); err != nil {
		t.Fatal(err)
	}
	writeBytesAt(t, path, area, stale)
}

// journalParams is params under journal resilience.
func (f *reencFixture) journalParams() header.ReencryptInitParams {
	p := f.params()
	p.Keyslot.Resilience, p.Keyslot.Hash, p.Keyslot.SectorSize = header.ReencryptResilienceJournal, "", 0
	return p
}

// TestResumeRefusesAHotZoneItsWriteCouldTear: a checksum hot zone written in
// part, on a device that gives no atomic write unit, is refused before any
// write. A crash during that write could leave a sector neither old nor new,
// and the checksums hold no copy of it. The volume, its stale header copy
// included, stays as it is and still finishes where writes cannot tear.
func TestResumeRefusesAHotZoneItsWriteCouldTear(t *testing.T) {
	for _, online := range []bool{false, true} {
		t.Run(onlineName(online), func(t *testing.T) {
			f := newReencFixture(t, 512)
			oldPos := reencTestPos(t, f.side(t, "0").offset)
			oldData := f.raw(t, oldPos, len(f.plain))
			f.crashAt(t, f.params(), "write the post-zone header", 1)
			at := int64(f.zone)
			writeBytesAt(t, f.path, oldPos+at, oldData[at:at+512])
			reencTestStaleSecondary(t, f.path)
			before := readFileBytes(t, f.path)

			live := &fakeLive{}
			live.install(t)
			err := f.runEither(t, atomicUnitSys(0), online)
			if !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "could leave a sector nothing restores") {
				t.Fatalf("resume: %v, want ErrUnsupported with the reason", err)
			}
			if len(live.calls) != 0 {
				t.Fatalf("mapping calls %v before the refusal, want none", live.calls)
			}
			if !bytes.Equal(before, readFileBytes(t, f.path)) {
				t.Fatal("the refused resume changed the volume")
			}
			if err := f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey); err != nil {
				t.Fatalf("resume where writes cannot tear: %v", err)
			}
			f.checkDone(t)
		})
	}
}

func onlineName(online bool) string {
	if online {
		return "online"
	}
	return "offline"
}

// runEither is run or runOnline.
func (f *reencFixture) runEither(t *testing.T, sys volumeSys, online bool) error {
	t.Helper()
	if online {
		return f.runOnline(t, sys)
	}
	return f.run(t, context.Background(), sys, f.oldKey, f.newKey)
}

// TestResumeReturnsBeforeAHotZoneStillOld: a crash after a checksum zone's
// checkpoint and before its data leaves every block old. On a device that
// gives no atomic write unit the run returns to the boundary before that
// zone, durably, and only then goes on, under journal.
func TestResumeReturnsBeforeAHotZoneStillOld(t *testing.T) {
	const boundary = "return to the boundary before the hot zone"
	for _, zone := range []int{0, 1} {
		for _, online := range []bool{false, true} {
			t.Run(fmt.Sprintf("zone %d/%s", zone, onlineName(online)), func(t *testing.T) {
				f := newReencFixture(t, 512)
				f.crashAt(t, f.params(), "write the hot zone data", zone)
				live := &fakeLive{}
				live.install(t)
				sys := atomicUnitSys(0)
				var ops []string
				sys.keyslotWriteStep = func(ctx context.Context, _ *keyslotDevice, op string) error {
					if len(ops) == 0 || ops[len(ops)-1] != op {
						ops = append(ops, op)
					}
					return ctx.Err()
				}
				if err := f.runEither(t, sys, online); err != nil {
					t.Fatalf("resume: %v", err)
				}
				want := []string{boundary, "switch the reencryption to journal resilience", "store the hot zone journal"}
				if len(ops) < len(want) || !slices.Equal(ops[:len(want)], want) {
					t.Fatalf("the resume wrote %q, want it to start with %q", ops, want)
				}
				if slices.Contains(ops, "write the recovered hot zone") || slices.Contains(ops, "store the hot zone checksums") {
					t.Fatalf("the resume wrote a checksum zone: %q", ops)
				}
				if online {
					start := uint64(zone) * f.zone
					if len(live.calls) < 2 || live.calls[0].op != "suspend" || live.calls[1].op != "reload" || live.calls[1].done != start {
						t.Fatalf("mapping calls %v, want a suspend and a reload at %d first", live.calls, start)
					}
				}
				f.checkDone(t)
			})
		}
	}
}

// TestResumeReturningBeforeAHotZoneSurvivesACrash cuts that return before
// each of its two header writes: the next resume finishes, and an online
// mapping stays suspended while the header still names the zone's checksums.
func TestResumeReturningBeforeAHotZoneSurvivesACrash(t *testing.T) {
	for _, op := range []string{"return to the boundary before the hot zone", "switch the reencryption to journal resilience"} {
		for _, online := range []bool{false, true} {
			t.Run(op+"/"+onlineName(online), func(t *testing.T) {
				f := newReencFixture(t, 512)
				f.crashAt(t, f.params(), "write the hot zone data", 1)
				live := &fakeLive{}
				live.install(t)
				sys := crashSys(op, 0)
				sys.atomicWriteUnit = atomicUnitSys(0).atomicWriteUnit
				if err := f.runEither(t, sys, online); !errors.Is(err, errReencTestCrash) {
					t.Fatalf("resume: %v, want the injected crash", err)
				}
				if online && op == "return to the boundary before the hot zone" {
					if len(live.calls) != 1 || live.calls[0].op != "suspend" {
						t.Fatalf("mapping calls %v, want the mapping left suspended", live.calls)
					}
				}
				if err := f.runEither(t, atomicUnitSys(0), online); err != nil {
					t.Fatalf("second resume: %v", err)
				}
				f.checkDone(t)
			})
		}
	}
}

// TestResumeRefusesAHotZoneThatChanged: the zone is read again once the
// mapping's I/O is stopped. One no longer wholly old is not given up: the
// header keeps its checksums.
func TestResumeRefusesAHotZoneThatChanged(t *testing.T) {
	f := newReencFixture(t, 512)
	f.crashAt(t, f.params(), "write the hot zone data", 1)
	at := reencTestPos(t, f.side(t, "0").offset) + int64(f.zone)
	block := f.raw(t, at, 512)
	live := &fakeLive{}
	live.onSuspend = func() {
		live.onSuspend = nil
		writeBytesAt(t, f.path, at, make([]byte, len(block)))
	}
	live.install(t)
	if err := f.runOnline(t, atomicUnitSys(0)); err == nil {
		t.Fatal("the run went on from a hot zone that changed under it")
	}
	writeBytesAt(t, f.path, at, block)
	_, m, err := readHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	st, in, err := m.ReencryptState()
	if err != nil || !in {
		t.Fatalf("the header is in no reencryption (%v)", err)
	}
	prog, err := st.Progress(m)
	if err != nil || !prog.InHotzone || prog.Hotzone.Offset != f.zone {
		t.Fatalf("the header records %+v (%v), want the hot zone at %d kept", prog, err, f.zone)
	}
	if err := f.runOnline(t, atomicUnitSys(0)); err != nil {
		t.Fatalf("resume with the zone back: %v", err)
	}
	f.checkDone(t)
}

// TestResumeGoesOnFromAHotZoneAlreadyRewritten: a hot zone the crash left
// wholly under the new key needs no recovery write, so the run goes on,
// under journal, on a device that gives no atomic write unit.
func TestResumeGoesOnFromAHotZoneAlreadyRewritten(t *testing.T) {
	t.Parallel()
	f := newReencFixture(t, 512)
	f.crashAt(t, f.params(), "write the post-zone header", 1)
	sys := atomicUnitSys(0)
	journal := false
	sys.keyslotWriteStep = func(ctx context.Context, _ *keyslotDevice, op string) error {
		switch op {
		case "write the recovered hot zone":
			t.Error("a hot zone already under the new key was written again")
		case "store the hot zone checksums":
			t.Error("a checksum zone was written where writes can tear")
		case "store the hot zone journal":
			journal = true
		}
		return ctx.Err()
	}
	if err := f.run(t, context.Background(), sys, f.oldKey, f.newKey); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if !journal {
		t.Fatal("the rest of the run stored no journal")
	}
	f.checkDone(t)
}

// TestResumeSurvivesACutDuringTheRecoveryWrite interrupts the recovery write
// itself, leaving another mix of old and new than the first crash did: the
// next resume still finds what each sector holds.
func TestResumeSurvivesACutDuringTheRecoveryWrite(t *testing.T) {
	again := func(t *testing.T, f *reencFixture, sys volumeSys, tear func()) {
		t.Helper()
		crash := sys
		reached := false
		crash.keyslotWriteStep = func(ctx context.Context, _ *keyslotDevice, op string) error {
			if op != "write the recovered hot zone" {
				return ctx.Err()
			}
			reached = true
			tear()
			return errReencTestCrash
		}
		if err := f.run(t, context.Background(), crash, f.oldKey, f.newKey); !errors.Is(err, errReencTestCrash) || !reached {
			t.Fatalf("second run: %v (recovery write reached: %v), want the injected crash", err, reached)
		}
		if err := f.run(t, context.Background(), sys, f.oldKey, f.newKey); err != nil {
			t.Fatalf("third run: %v", err)
		}
		f.checkDone(t)
	}
	t.Run("checksum", func(t *testing.T) {
		t.Parallel()
		f, oldPos, oldData := tornGeometryRun(t)
		zone := int64(f.zone)
		newData := f.raw(t, oldPos, len(f.plain))
		old := func(sector int64) {
			at := zone + sector*512
			writeBytesAt(t, f.path, oldPos+at, oldData[at:at+512])
		}
		old(1)
		old(9)
		again(t, f, atomicUnitSys(512), func() {
			writeBytesAt(t, f.path, oldPos+zone, newData[zone:2*zone])
			old(0)
			old(6)
			old(12)
		})
	})
	t.Run("journal", func(t *testing.T) {
		t.Parallel()
		f := newReencFixture(t, 512)
		oldPos := reencTestPos(t, f.side(t, "0").offset)
		oldData := f.raw(t, oldPos, len(f.plain))
		f.crashAt(t, f.journalParams(), "write the post-zone header", 1)
		at := int64(f.zone)
		// Sectors torn inside: the journal restores what no mix explains.
		writeBytesAt(t, f.path, oldPos+at, oldData[at:at+200])
		again(t, f, atomicUnitSys(0), func() {
			writeBytesAt(t, f.path, oldPos+at+512, oldData[at+512:at+512+300])
		})
	})
}

// TestReencryptCheckpointFitsAtEveryDecimalWidth: the header holds the
// checkpoint in the middle of the data but not a later one, whose done
// length has a digit more. The run is refused at the start, not at that zone.
func TestReencryptCheckpointFitsAtEveryDecimalWidth(t *testing.T) {
	t.Parallel()
	const total, zone = 12288, 1024
	f := newReencFixtureSized(t, 512, 512, zone, total)
	if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
		t.Fatalf("start: %v", err)
	}
	at := func(offset uint64) func(*header.BinaryHeader, *header.Metadata) (*header.Metadata, error) {
		return func(_ *header.BinaryHeader, m *header.Metadata) (*header.Metadata, error) {
			s, _, err := m.ReencryptState()
			if err != nil {
				return nil, err
			}
			return header.ReencryptCheckpoint(m, s, offset, zone, total)
		}
	}
	reencTestFillHeaderFor(t, f.path, at(total/2))
	hdr, m, err := readHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	for offset, fits := range map[uint64]bool{total / 2: true, 10240: false} {
		c, err := at(offset)(hdr, m)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := encodeReencryptHeader(hdr, c); (err == nil) != fits {
			t.Fatalf("checkpoint at %d: %v, want it to fit: %v", offset, err, fits)
		}
	}
	before := readFileBytes(t, f.path)
	err = f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey)
	if err == nil || !strings.Contains(err.Error(), "does not fit the header's JSON area") {
		t.Fatalf("run whose later checkpoint cannot fit: %v", err)
	}
	if !bytes.Equal(before, readFileBytes(t, f.path)) {
		t.Fatal("the refused run changed the volume")
	}
}

// TestWidestCheckpointBoundsEveryCheckpoint: no checkpoint the run can write
// is longer than the one its room is measured with.
func TestWidestCheckpointBoundsEveryCheckpoint(t *testing.T) {
	t.Parallel()
	const total, zone = 24*4096 + 512, 1024
	f := newReencFixtureSized(t, 512, 512, zone, total)
	if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
		t.Fatalf("start: %v", err)
	}
	size := func(m *header.Metadata) int {
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return len(raw)
	}
	err := f.withDevice(t, reencTestSys(), func(dev *keyslotDevice) error {
		r, err := loadReencryptRunner(dev, enclaveFrom(t, f.oldKey), enclaveFrom(t, f.newKey), reencryptRunOptions{maxHotzone: zone})
		if err != nil {
			return err
		}
		mid, err := header.ReencryptCheckpoint(r.m, r.state, 48*zone, zone, r.dataSize)
		if err != nil {
			return err
		}
		bound := size(r.widestCheckpoint(mid))
		for offset := uint64(0); offset < r.dataSize; offset += zone {
			for _, length := range []uint64{0, min(zone, r.dataSize-offset)} {
				c, err := header.ReencryptCheckpoint(r.m, r.state, offset, length, r.dataSize)
				if err != nil {
					return err
				}
				if got := size(c); got > bound {
					t.Errorf("checkpoint at %d of %d bytes: %d bytes of JSON, over the bound %d", offset, length, got, bound)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestRefusedResumeLeavesAStaleHeaderCopy: whatever refuses a resume, the
// older header copy is not repaired from the newer one first.
func TestRefusedResumeLeavesAStaleHeaderCopy(t *testing.T) {
	refused := errors.New("refused by the mapping")
	for name, tc := range map[string]struct {
		live  *fakeLive // nil offline
		block uint32
		zone  uint64
		hot   uint64 // the recorded hot zone's length, 0 to leave it
		want  error
		calls int
	}{
		"hot zone not whole checksum blocks": {block: 4096, zone: 8192, hot: 512, want: ErrInvalidHeader},
		"mapping refused at open":            {live: &fakeLive{openErr: refused}, block: 512, zone: 1024, want: refused},
		"mapping refused at the suspend":     {live: &fakeLive{suspendErr: refused}, block: 512, zone: 1024, want: refused, calls: 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newReencFixtureSized(t, 512, tc.block, tc.zone, int(tc.zone)*reencTestZones)
			f.crashAt(t, f.params(), "write the hot zone data", 1)
			if tc.hot != 0 {
				reencTestResizeHotzone(t, f.path, tc.hot)
			}
			reencTestStaleSecondary(t, f.path)
			before := readFileBytes(t, f.path)
			var err error
			if tc.live != nil {
				tc.live.install(t)
				err = f.runOnline(t, reencTestSys())
				if len(tc.live.calls) != tc.calls {
					t.Fatalf("mapping calls %v, want %d", tc.live.calls, tc.calls)
				}
			} else {
				err = f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("resume: %v, want %v", err, tc.want)
			}
			if !bytes.Equal(before, readFileBytes(t, f.path)) {
				t.Fatal("the refused resume changed the volume")
			}
		})
	}
}

// TestResumeAcceptsATrailingSector resumes a checksum run, as another tool
// starts it, over data that ends in a sector past the last whole checksum
// block: the rest of the run moves to journal and the last sector is
// rewritten too.
func TestResumeAcceptsATrailingSector(t *testing.T) {
	for name, tc := range map[string]struct {
		op string // "" leaves the run at its first checkpoint
		n  int
	}{
		"at the start":     {},
		"at a checkpoint":  {"store the hot zone checksums", 2},
		"in a hot zone":    {"write the hot zone data", 2},
		"at the last step": {"write the LUKS2 header", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const block, zone, tail = 4096, 8192, 512
			f := newReencFixtureSized(t, 512, block, zone, reencTestZones*zone+tail)
			side := f.side(t, "0")
			end := reencTestPos(t, side.offset) + reencTestZones*zone
			last := f.raw(t, end, tail)
			if tc.op == "write the LUKS2 header" {
				// Only the final header is left: the tool that started the
				// run has already rewritten the trailing sector.
				last = bytes.Clone(f.plain[reencTestZones*zone:])
				if err := side.crypt(enclaveFrom(t, f.newKey), last, reencTestZones*zone, false); err != nil {
					t.Fatal(err)
				}
			}
			// The first part of the run sees whole checksum blocks only, as
			// a run of this library refuses to start over a trailing sector.
			if err := os.Truncate(f.path, end); err != nil {
				t.Fatal(err)
			}
			if tc.op == "" {
				if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
					t.Fatalf("start: %v", err)
				}
			} else {
				f.crashAt(t, f.params(), tc.op, tc.n)
			}
			writeBytesAt(t, f.path, end, last)
			if err := f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey); err != nil {
				t.Fatalf("resume over a trailing sector: %v", err)
			}
			f.checkDone(t)
		})
	}
}

// TestFailedFirstLoadLeavesTheVolume: a mapping whose first table does not
// load leaves the header and the data as they were, and the error says
// whether the mapping runs again.
func TestFailedFirstLoadLeavesTheVolume(t *testing.T) {
	failed := errors.New("load failed")
	for name, tc := range map[string]struct {
		restoreErr error
		want, not  string
	}{
		"restored":     {nil, "runs again on the table it had", "left suspended"},
		"not restored": {errors.New("restore failed"), "left suspended", "runs again"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newReencFixture(t, 512)
			if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
				t.Fatalf("start: %v", err)
			}
			before := readFileBytes(t, f.path)
			live := &fakeLive{reloadErr: failed, restoreErr: tc.restoreErr}
			live.install(t)
			err := f.runOnline(t, reencTestSys())
			if !errors.Is(err, failed) || (tc.restoreErr != nil && !errors.Is(err, tc.restoreErr)) {
				t.Fatalf("run: %v, want the load's error", err)
			}
			if !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), tc.not) {
				t.Fatalf("run: %v, want it to say %q", err, tc.want)
			}
			if !bytes.Equal(before, readFileBytes(t, f.path)) {
				t.Fatal("a failed first load changed the volume")
			}
		})
	}
}
