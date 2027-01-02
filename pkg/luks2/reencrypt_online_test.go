// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/areacipher"
	"github.com/jeremyhahn/go-luks2/internal/fips"
	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/internal/reencryptlive"
)

// liveCall is one call an online run made on its mapping.
type liveCall struct {
	op   string // "suspend", "reload" or "restore"
	done uint64 // the reload's done offset
}

func (c liveCall) String() string {
	if c.op == "reload" {
		return fmt.Sprintf("reload(%d)", c.done)
	}
	return c.op
}

// fakeLive is a reencryptlive driver whose mapping records its calls and
// fails a suspend or reload on demand.
type fakeLive struct {
	name   string
	opened int
	// closed counts the run's Close calls.
	closed     int
	layout     reencryptlive.Layout
	calls      []liveCall
	suspendErr error
	// onSuspend runs in each Suspend, as a write that lands before it does.
	onSuspend  func()
	reloadErr  error
	restoreErr error
	// destErr refuses the destination table; destChecks counts the checks.
	destErr    error
	destChecks int
	// openErr refuses the mapping when the run opens it.
	openErr error
	// checked records each target the checker was asked about, checkUUID
	// the header UUID of the last; checkErr is what the checker returns.
	checked   []reencryptlive.Target
	checkUUID string
	checkErr  error
}

func (f *fakeLive) Suspend(context.Context) error {
	f.calls = append(f.calls, liveCall{op: "suspend"})
	if f.onSuspend != nil {
		f.onSuspend()
	}
	return f.suspendErr
}

// CheckDestination records the check of the destination table.
func (f *fakeLive) CheckDestination(context.Context) error {
	f.destChecks++
	return f.destErr
}

// Close records the run's release of the mapping.
func (f *fakeLive) Close() error {
	f.closed++
	return nil
}

func (f *fakeLive) Reload(_ context.Context, done uint64) error {
	f.calls = append(f.calls, liveCall{op: "reload", done: done})
	return f.reloadErr
}

// Restore records the run giving the mapping back its own table.
func (f *fakeLive) Restore(context.Context) error {
	f.calls = append(f.calls, liveCall{op: "restore"})
	return f.restoreErr
}

// install makes f the online driver for the test.
func (f *fakeLive) install(t *testing.T) {
	t.Helper()
	prev := reencryptlive.SetDriver(func(_ context.Context, name, _ string, l reencryptlive.Layout) (reencryptlive.Mapping, error) {
		f.opened++
		f.name, f.layout = name, l
		if f.openErr != nil {
			return nil, f.openErr
		}
		return f, nil
	})
	prevCheck := reencryptlive.SetChecker(func(_ context.Context, name, uuid string, tg reencryptlive.Target) error {
		f.checked = append(f.checked, tg)
		f.checkUUID = uuid
		return f.checkErr
	})
	t.Cleanup(func() {
		reencryptlive.SetDriver(prev)
		reencryptlive.SetChecker(prevCheck)
	})
}

// onlineSys is sys with blockDeviceOf passing the file image as a block
// device, as an online run needs one.
func onlineSys(sys volumeSys) volumeSys {
	sys.blockDeviceOf = func(*os.File) (uint64, error) { return 0x0703, nil }
	// A 4Kn device: checksum resilience over any sector size it formats.
	sys.atomicWriteUnit = func(*os.File) (uint64, error) { return 4096, nil }
	return sys
}

// onVol is the mapping name the online tests rotate the volume over.
const onVol = "vol"

// checkZoneCalls checks calls is a suspend and a reload of start (every
// online run first reloads the mapping at the header's progress), then per
// zone a suspend and a reload of the zone's end, in order, up to total.
func checkZoneCalls(t *testing.T, calls []liveCall, start, zone, total uint64) {
	t.Helper()
	want := []liveCall{{op: "suspend"}, {op: "reload", done: start}}
	for off := start; off < total; off += zone {
		want = append(want, liveCall{op: "suspend"}, liveCall{op: "reload", done: min(off+zone, total)})
	}
	if fmt.Sprint(calls) != fmt.Sprint(want) {
		t.Fatalf("mapping calls = %v, want %v", calls, want)
	}
}

func TestReencryptOnlineSuspendsAndReloadsEachZone(t *testing.T) {
	f := rotFixture(t, 512)
	live := &fakeLive{}
	live.install(t)
	v := rotOpen(t, f.path, onlineSys(reencTestSys()))
	var total uint64
	nk, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{
		Mapping:  onVol,
		Keyslots: rotSlot0(t),
		Progress: func(p ReencryptProgress) { total = p.Total },
	})
	if err != nil {
		t.Fatalf("Reencrypt online: %v", err)
	}
	defer nk.Destroy()
	rotCheck(t, f, rotKeyBytes(t, nk), conformancePassphrase)
	if live.opened != 1 || live.closed != 1 || live.name != "vol" || live.layout.Major != 7 || live.layout.Minor != 3 {
		t.Fatalf("driver opened %d times (closed %d), name %q, device %d:%d", live.opened, live.closed, live.name, live.layout.Major, live.layout.Minor)
	}
	if total == 0 {
		t.Fatal("no progress reported")
	}
	checkZoneCalls(t, live.calls, 0, f.zone, total)
}

// A failure before the zone's data write leaves the medium as the old
// table maps it: the mapping is reloaded with the table for the zone's start.
func TestReencryptOnlineFailureBeforeTheDataWriteReloadsBefore(t *testing.T) {
	for _, tc := range []struct{ res, op string }{
		{ReencryptResilienceJournal, "store the hot zone journal"},
		{ReencryptResilienceChecksum, "store the hot zone checksums"},
	} {
		t.Run(tc.res, func(t *testing.T) {
			f := rotFixture(t, 512)
			live := &fakeLive{}
			live.install(t)
			const n = 2
			v := rotOpen(t, f.path, onlineSys(crashSys(tc.op, n)))
			_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Resilience: tc.res, Keyslots: rotSlot0(t)})
			if !errors.Is(err, errReencTestCrash) {
				t.Fatalf("Reencrypt: %v, want the injected crash", err)
			}
			if strings.Contains(err.Error(), "left suspended") {
				t.Fatalf("a failure before the data write reports the mapping suspended: %v", err)
			}
			calls := live.calls
			if len(calls) < 2 {
				t.Fatalf("mapping calls = %v", calls)
			}
			last := calls[len(calls)-2:]
			if last[0].op != "suspend" || last[1] != (liveCall{op: "reload", done: n * f.zone}) {
				t.Fatalf("mapping calls end %v, want suspend, reload(%d)", last, n*f.zone)
			}
			checkZoneCalls(t, calls[:len(calls)-2], 0, f.zone, n*f.zone)
		})
	}
}

// A failure after the zone's data write leaves the mapping suspended: no
// reload follows the last suspend, and the error says so.
func TestReencryptOnlineFailureAfterTheDataWriteStaysSuspended(t *testing.T) {
	f := rotFixture(t, 512)
	live := &fakeLive{}
	live.install(t)
	const n = 1
	v := rotOpen(t, f.path, onlineSys(crashSys("write the post-zone header", n)))
	_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Resilience: ReencryptResilienceJournal, Keyslots: rotSlot0(t)})
	if !errors.Is(err, errReencTestCrash) {
		t.Fatalf("Reencrypt: %v, want the injected crash", err)
	}
	if !strings.Contains(err.Error(), "left suspended") {
		t.Fatalf("the error does not say the mapping is left suspended: %v", err)
	}
	calls := live.calls
	if len(calls) == 0 || calls[len(calls)-1].op != "suspend" {
		t.Fatalf("mapping calls = %v, want a final suspend with no reload after it", calls)
	}
	checkZoneCalls(t, calls[:len(calls)-1], 0, f.zone, n*f.zone)
}

// A failure of the hot-zone header write itself leaves the mapping
// suspended: the header may be durable, and a write let through now would be
// undone by the zone's recovery on resume.
func TestReencryptOnlineHotHeaderFailureStaysSuspended(t *testing.T) {
	f := rotFixture(t, 512)
	live := &fakeLive{}
	live.install(t)
	const n = 1
	v := rotOpen(t, f.path, onlineSys(crashSys("write the hot zone header", n)))
	_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Resilience: ReencryptResilienceJournal, Keyslots: rotSlot0(t)})
	if !errors.Is(err, errReencTestCrash) || !strings.Contains(err.Error(), "left suspended") {
		t.Fatalf("Reencrypt = %v, want the injected crash with the mapping left suspended", err)
	}
	calls := live.calls
	if len(calls) == 0 || calls[len(calls)-1].op != "suspend" {
		t.Fatalf("mapping calls = %v, want a final suspend with no reload after it", calls)
	}
}

// A crash after the last post-zone header, before the finalization, leaves
// a header whose done range is dynamic (length 0) and complete: the online
// resume reloads the whole mapped length under the new key first and goes
// straight to the finalization, never back under the old key.
func TestResumeReencryptOnlineAfterTheLastZoneReloadsAllNew(t *testing.T) {
	f := rotFixture(t, 512)
	crash := &fakeLive{}
	crash.install(t)
	sys := onlineSys(reencTestSys())
	zoned := false
	sys.keyslotWriteStep = func(ctx context.Context, _ *keyslotDevice, op string) error {
		switch op {
		case "write the post-zone header", "write the hot zone header", "store the hot zone checksums", "store the hot zone journal", "write the hot zone data":
			zoned = true
			return ctx.Err()
		}
		if zoned {
			return errReencTestCrash
		}
		return ctx.Err()
	}
	var total uint64
	v := rotOpen(t, f.path, sys)
	if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t),
		Progress: func(p ReencryptProgress) { total = p.Total }}); !errors.Is(err, errReencTestCrash) {
		t.Fatalf("Reencrypt: %v, want the injected crash in the finalization", err)
	}
	if last := crash.calls[len(crash.calls)-1]; last != (liveCall{op: "reload", done: total}) {
		t.Fatalf("the crashed run's last mapping call = %v, want reload(%d)", last, total)
	}
	_, m, err := readHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	state, in, err := m.ReencryptState()
	if err != nil || !in {
		t.Fatalf("the crashed header is not in reencryption (%v)", err)
	}
	if p, err := state.Progress(m); err != nil || !p.Complete || p.InHotzone {
		t.Fatalf("progress = %+v, %v; want complete, no hot zone", p, err)
	}

	live := &fakeLive{}
	live.install(t)
	v2 := rotOpen(t, f.path, onlineSys(reencTestSys()))
	nk, err := v2.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{Mapping: onVol})
	if err != nil {
		t.Fatalf("ResumeReencrypt online: %v", err)
	}
	defer nk.Destroy()
	rotCheck(t, f, rotKeyBytes(t, nk), conformancePassphrase)
	want := []liveCall{{op: "suspend"}, {op: "reload", done: total}}
	if fmt.Sprint(live.calls) != fmt.Sprint(want) {
		t.Fatalf("resume mapping calls = %v, want %v", live.calls, want)
	}
}

// A volume whose device ends with a partial encryption sector (4096-byte
// sectors, 512 bytes over) rotates online over the whole sectors only: the
// mapping, the checksums and the progress share one aligned length.
func TestReencryptOnlinePartialTrailingSector(t *testing.T) {
	f := rotFixture(t, 4096)
	img, err := os.OpenFile(f.path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	st, err := img.Stat()
	if err == nil {
		err = img.Truncate(st.Size() + 512)
	}
	if cerr := img.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatal(err)
	}
	live := &fakeLive{}
	live.install(t)
	v := rotOpen(t, f.path, onlineSys(reencTestSys()))
	var total uint64
	nk, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Resilience: ReencryptResilienceChecksum, Keyslots: rotSlot0(t),
		Progress: func(p ReencryptProgress) { total = p.Total }})
	if err != nil {
		t.Fatalf("Reencrypt online: %v", err)
	}
	defer nk.Destroy()
	rotCheck(t, f, rotKeyBytes(t, nk), conformancePassphrase)
	if total%4096 != 0 || live.layout.Length != total || len(live.checked) == 0 || live.checked[0].Length != total {
		t.Fatalf("total %d, mapped %d, checked %v; want one 4096-aligned length", total, live.layout.Length, live.checked)
	}
}

// Online rotation with resilience none is refused before the header
// changes: a crash inside a zone could not be recovered.
func TestReencryptOnlineRefusesResilienceNone(t *testing.T) {
	f := rotFixture(t, 512)
	before := readFileBytes(t, f.path)
	live := &fakeLive{}
	live.install(t)
	v := rotOpen(t, f.path, onlineSys(reencTestSys()))
	_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Resilience: ReencryptResilienceNone, Keyslots: rotSlot0(t)})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Reencrypt online with resilience none = %v, want ErrUnsupported", err)
	}
	if !bytes.Equal(readFileBytes(t, f.path), before) || live.opened != 0 || len(live.calls) != 0 {
		t.Fatal("a refused online rotation changed the volume or touched the mapping")
	}
}

// Online rotation refuses a volume whose data segment carries integrity,
// with ErrUnsupported, before any header write, driver open or table load:
// a sector rewrite would destroy the dm-integrity tags, and cryptsetup does
// not reencrypt integrity segments either.
func TestReencryptOnlineRefusesIntegrity(t *testing.T) {
	t.Run("start", func(t *testing.T) {
		f := rotFixture(t, 512)
		live := &fakeLive{}
		live.install(t)
		v := rotOpen(t, f.path, onlineSys(reencTestSys()))
		key := rotUnlock(t, v)
		reencTestAddIntegrity(t, f.path)
		before := readFileBytes(t, f.path)
		v2 := rotOpen(t, f.path, onlineSys(reencTestSys()))
		_, err := v2.Reencrypt(context.Background(), key, ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)})
		if !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "integrity") {
			t.Fatalf("Reencrypt online of an integrity segment = %v, want ErrUnsupported", err)
		}
		if !bytes.Equal(readFileBytes(t, f.path), before) || live.opened != 0 || len(live.calls) != 0 {
			t.Fatal("a refused online rotation of an integrity segment changed the volume or touched the mapping")
		}
	})
	t.Run("resume", func(t *testing.T) {
		f := rotFixture(t, 512)
		live := &fakeLive{}
		live.install(t)
		v := rotOpen(t, f.path, onlineSys(reencTestSys()))
		live.suspendErr = errors.New("suspend refused")
		if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)}); err == nil {
			t.Fatal("Reencrypt with a failing suspend succeeded")
		}
		live.suspendErr = nil
		reencTestAddIntegrity(t, f.path)
		before := readFileBytes(t, f.path)
		opened, calls := live.opened, len(live.calls)
		v2 := rotOpen(t, f.path, onlineSys(reencTestSys()))
		_, err := v2.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{Mapping: onVol})
		if !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "integrity") {
			t.Fatalf("ResumeReencrypt online of an integrity segment = %v, want ErrUnsupported", err)
		}
		if !bytes.Equal(readFileBytes(t, f.path), before) || live.opened != opened || len(live.calls) != calls {
			t.Fatal("a refused online resume of an integrity segment changed the volume or touched the mapping")
		}
	})
}

// A live zone is read with direct I/O on the backing device, past its page
// cache; a device that cannot read past its cache fails the run before the
// zone is rewritten, and the mapping is not left suspended.
func TestReencryptOnlineReadsZonesPastTheCache(t *testing.T) {
	t.Run("direct", func(t *testing.T) {
		f := rotFixture(t, 512)
		live := &fakeLive{}
		live.install(t)
		sys := onlineSys(reencTestSys())
		real := sys.readDeviceDirect
		reads := 0
		sys.readDeviceDirect = func(ctx context.Context, path string, off int64, n int) ([]byte, error) {
			reads++
			return real(ctx, path, off, n)
		}
		v := rotOpen(t, f.path, sys)
		if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)}); err != nil {
			t.Fatalf("Reencrypt online: %v", err)
		}
		if reads == 0 {
			t.Fatal("no live zone was read with direct I/O")
		}
	})
	t.Run("refused", func(t *testing.T) {
		f := rotFixture(t, 512)
		live := &fakeLive{}
		live.install(t)
		sys := onlineSys(reencTestSys())
		errDirect := errors.New("O_DIRECT refused")
		sys.readDeviceDirect = func(context.Context, string, int64, int) ([]byte, error) { return nil, errDirect }
		v := rotOpen(t, f.path, sys)
		_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)})
		if !errors.Is(err, errDirect) {
			t.Fatalf("Reencrypt online with no direct reads: %v, want the read's error", err)
		}
		if strings.Contains(err.Error(), "left suspended") {
			t.Fatalf("a failed direct read before the data write left the mapping suspended: %v", err)
		}
		if calls := live.calls; len(calls) == 0 || calls[len(calls)-1].op != "reload" {
			t.Fatalf("mapping calls %v do not end with a reload", calls)
		}
	})
	t.Run("short", func(t *testing.T) {
		// A device shrunk under the run: the direct read returns a
		// sector-aligned prefix and no error. The zone is refused, never
		// rewritten and checkpointed past what was read.
		f := rotFixture(t, 512)
		live := &fakeLive{}
		live.install(t)
		sys := onlineSys(reencTestSys())
		real := sys.readDeviceDirect
		sys.readDeviceDirect = func(ctx context.Context, path string, off int64, n int) ([]byte, error) {
			b, err := real(ctx, path, off, n)
			if len(b) > 512 {
				b = b[:len(b)-512]
			}
			return b, err
		}
		v := rotOpen(t, f.path, sys)
		_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)})
		if !errors.Is(err, ErrIO) || !strings.Contains(err.Error(), "short read") {
			t.Fatalf("Reencrypt online over a short direct read: %v, want ErrIO", err)
		}
		if got := f.readPlain(t, "0", f.oldKey); !bytes.Equal(got, f.plain) {
			t.Fatal("a short read rewrote data")
		}
	})
}

// A reload failure is reported, and no zone runs after it.
func TestReencryptOnlineReloadFailure(t *testing.T) {
	f := rotFixture(t, 512)
	live := &fakeLive{reloadErr: errors.New("reload failed")}
	live.install(t)
	v := rotOpen(t, f.path, onlineSys(reencTestSys()))
	_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)})
	if err == nil || !strings.Contains(err.Error(), "reload the mapping") {
		t.Fatalf("Reencrypt with a failing reload: %v", err)
	}
	if got := fmt.Sprint(live.calls); got != "[suspend reload(0) restore]" {
		t.Fatalf("mapping calls = %v, want one suspend and one reload, then the table it had restored", live.calls)
	}
}

// A suspend failure stops the run before the zone is touched.
func TestReencryptOnlineSuspendFailure(t *testing.T) {
	f := rotFixture(t, 512)
	live := &fakeLive{suspendErr: errors.New("suspend failed")}
	live.install(t)
	v := rotOpen(t, f.path, onlineSys(reencTestSys()))
	_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)})
	if err == nil || !strings.Contains(err.Error(), "suspend the mapping") {
		t.Fatalf("Reencrypt with a failing suspend: %v", err)
	}
	if len(live.calls) != 1 {
		t.Fatalf("mapping calls = %v, want the one failed suspend", live.calls)
	}
}

// An online resume first reloads the mapping at the header's recorded
// progress (recovering a hot zone first), then runs the remaining zones.
func TestResumeReencryptOnlineReloadsTheRecordedProgressFirst(t *testing.T) {
	for _, tc := range []struct {
		name, res, op string
		// resumeAt is the done offset the resume reloads first, in zones.
		resumeAt uint64
	}{
		// A crash after the data write and before the post-zone header
		// leaves zone 1 the header's hot zone: recovered, then reloaded at its end.
		{"in a hot zone", ReencryptResilienceJournal, "write the post-zone header", 2},
		// A crash before the hot zone header leaves no hot zone: the
		// mapping is reloaded where the last post-zone header left it.
		{"not in a hot zone", ReencryptResilienceJournal, "write the hot zone header", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := rotFixture(t, 512)
			crash := &fakeLive{}
			crash.install(t)
			v := rotOpen(t, f.path, onlineSys(crashSys(tc.op, 1)))
			if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Resilience: tc.res, Keyslots: rotSlot0(t)}); !errors.Is(err, errReencTestCrash) {
				t.Fatalf("Reencrypt: %v, want the injected crash", err)
			}
			_, m, err := readHeaderForTest(f.path)
			if err != nil {
				t.Fatal(err)
			}
			if _, in, err := m.ReencryptState(); err != nil || !in {
				t.Fatalf("the crashed header is not in reencryption (%v)", err)
			}

			live := &fakeLive{}
			live.install(t)
			v2 := rotOpen(t, f.path, onlineSys(reencTestSys()))
			var total uint64
			nk, err := v2.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{
				Mapping:  onVol,
				Progress: func(p ReencryptProgress) { total = p.Total },
			})
			if err != nil {
				t.Fatalf("ResumeReencrypt online: %v", err)
			}
			defer nk.Destroy()
			rotCheck(t, f, rotKeyBytes(t, nk), conformancePassphrase)
			first := tc.resumeAt * f.zone
			if len(live.calls) < 2 || live.calls[0].op != "suspend" || live.calls[1] != (liveCall{op: "reload", done: first}) {
				t.Fatalf("resume mapping calls = %v, want suspend, reload(%d) first", live.calls, first)
			}
			checkZoneCalls(t, live.calls, first, f.zone, total)
			if crash.layout.Resume || !live.layout.Resume {
				t.Fatalf("layout Resume: fresh run %v, resume %v; want false, true", crash.layout.Resume, live.layout.Resume)
			}
		})
	}
}

// TestReencryptChecksumGeometryRefusesAPartialFinalBlock: an imported run
// with 512-byte encryption sectors, 4096-byte checksum blocks and data
// ending 512 bytes into its last block is refused before the run writes:
// its last zone could be neither checkpointed nor recovered.
func TestReencryptChecksumGeometryRefusesAPartialFinalBlock(t *testing.T) {
	if err := reencryptChecksumGeometry(ReencryptResilienceChecksum, 4096, 8*4096+512); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("a partial final checksum block: %v, want ErrUnsupported", err)
	}
	if err := reencryptChecksumGeometry(ReencryptResilienceChecksum, 4096, 8*4096); err != nil {
		t.Fatalf("whole checksum blocks: %v", err)
	}
	if err := reencryptChecksumGeometry(ReencryptResilienceJournal, 4096, 8*4096+512); err != nil {
		t.Fatalf("journal over any length: %v", err)
	}
}

// TestReencryptCheckProgressRefusesInconsistentExtents: a done prefix past
// the data or inside a sector, or a hot zone that does not follow it within
// the data, is refused before any table goes live.
func TestReencryptCheckProgressRefusesInconsistentExtents(t *testing.T) {
	r := &reencryptRunner{dataSize: 1 << 20, old: reencryptSide{sectorBytes: 512}, new: reencryptSide{sectorBytes: 4096}}
	zone := func(off, n uint64) header.ReencryptProgress {
		return header.ReencryptProgress{InHotzone: true, Hotzone: header.ReencryptRange{Offset: off, Length: n}}
	}
	for _, tc := range []struct {
		name   string
		prog   header.ReencryptProgress
		offset uint64
		ok     bool
	}{
		{"between zones", header.ReencryptProgress{}, 64 << 10, true},
		{"complete", header.ReencryptProgress{}, 1 << 20, true},
		{"past the data", header.ReencryptProgress{}, 2 << 20, false},
		{"inside a sector", header.ReencryptProgress{}, 4096 + 512, false},
		{"hot zone", zone(64<<10, 64<<10), 64 << 10, true},
		{"hot zone elsewhere", zone(128<<10, 64<<10), 64 << 10, false},
		{"hot zone past the data", zone(64<<10, 1<<20), 64 << 10, false},
		{"empty hot zone", zone(64<<10, 0), 64 << 10, false},
	} {
		err := r.checkProgress(tc.prog, tc.offset)
		if tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrInvalidHeader)) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// TestRecoverChecksumBlockTriesTheRewrittenBlockFirst pins that a wholly
// rewritten checksum block, the common state after a crash, is recovered
// without first enumerating every sector-wise mix: at 16 sectors a mask
// list alone is 512 KiB, which the lazy order never allocates.
func TestRecoverChecksumBlockTriesTheRewrittenBlockFirst(t *testing.T) {
	tr, ok := areacipher.Parse("aes-xts-plain64")
	if !ok {
		t.Fatal("aes-xts-plain64 is not parsed")
	}
	side := reencryptSide{sectorSize: 512, sectorBytes: 512, transform: tr}
	oldKey := enclaveFrom(t, bytes.Repeat([]byte{0x11}, 64))
	newKey := enclaveFrom(t, bytes.Repeat([]byte{0x22}, 64))
	const size, rel = 8192, 1 << 20
	r := &reencryptRunner{oldKey: oldKey, newKey: newKey, old: side, new: side, sum: sha256.New, hashSize: sha256.Size, block: size}

	plain := bytes.Repeat([]byte("generic payload "), size/16)
	oldCipher := bytes.Clone(plain)
	if err := side.crypt(oldKey, oldCipher, rel, false); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(oldCipher)
	newCipher := bytes.Clone(plain)
	if err := side.crypt(newKey, newCipher, rel, false); err != nil {
		t.Fatal(err)
	}

	block := bytes.Clone(newCipher)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	err := r.recoverChecksumBlock(block, rel, want[:])
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("recoverChecksumBlock: %v", err)
	}
	if !bytes.Equal(block, plain) {
		t.Fatal("the rewritten block did not recover to its plaintext")
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 256<<10 {
		t.Fatalf("recovering a rewritten block allocated %d bytes; the mixes were enumerated before the whole block was tried", got)
	}
}

// With no online driver linked in, an online rotation is unsupported.
// readFileBytes returns the whole volume image at path.
func readFileBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

func TestReencryptOnlineWithoutADriver(t *testing.T) {
	prev := reencryptlive.SetDriver(nil)
	prevCheck := reencryptlive.SetChecker(nil)
	t.Cleanup(func() {
		reencryptlive.SetDriver(prev)
		reencryptlive.SetChecker(prevCheck)
	})
	f := rotFixture(t, 512)
	before := readFileBytes(t, f.path)
	v := rotOpen(t, f.path, onlineSys(reencTestSys()))
	_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Reencrypt online without a driver: %v, want ErrUnsupported", err)
	}
	if !bytes.Equal(readFileBytes(t, f.path), before) {
		t.Fatal("a refused online Reencrypt changed the volume")
	}
}

// TestReencryptOnlineRefusedMappingLeavesTheHeader runs the mapping checks
// before any header write: a refused mapping (another volume's, a wrong
// length, another holder) leaves the volume byte for byte as it was, and the
// checker is asked about the run's own target.
func TestReencryptOnlineRefusedMappingLeavesTheHeader(t *testing.T) {
	f := rotFixture(t, 512)
	before := readFileBytes(t, f.path)
	live := &fakeLive{checkErr: errors.New("the mapping is not the device's sole holder")}
	live.install(t)
	v := rotOpen(t, f.path, onlineSys(reencTestSys()))
	_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)})
	if !errors.Is(err, live.checkErr) {
		t.Fatalf("Reencrypt with a refused mapping: %v, want the checker's error", err)
	}
	if live.opened != 0 {
		t.Fatalf("the driver was opened %d times after the checker refused", live.opened)
	}
	if !bytes.Equal(readFileBytes(t, f.path), before) {
		t.Fatal("a refused online Reencrypt changed the volume")
	}
	if len(live.checked) != 1 || live.checked[0].Major != 7 || live.checked[0].Minor != 3 || live.checked[0].Length == 0 || live.checkUUID == "" {
		t.Fatalf("checker targets %+v, uuid %q", live.checked, live.checkUUID)
	}
}

// TestReencryptOnlineChecksTheRunsTarget checks that the target the
// preflight checks is the layout the run then maps.
func TestReencryptOnlineChecksTheRunsTarget(t *testing.T) {
	f := rotFixture(t, 512)
	live := &fakeLive{}
	live.install(t)
	v := rotOpen(t, f.path, onlineSys(reencTestSys()))
	nk, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)})
	if err != nil {
		t.Fatalf("Reencrypt online: %v", err)
	}
	defer nk.Destroy()
	// Before the header changes the volume has one segment: the live table
	// must map it under the old key, with the segment's flags.
	l := live.layout
	old := reencryptlive.Crypt{Cipher: l.Old.Cipher, IVTweak: l.Old.IVTweak, SectorSize: l.Old.SectorSize, KeySize: 64}
	want := reencryptlive.Target{Major: l.Major, Minor: l.Minor, Offset: l.Offset, Length: l.Length, Old: old, New: old, Flags: l.Flags}
	if len(live.checked) != 1 || fmt.Sprint(live.checked[0]) != fmt.Sprint(want) {
		t.Fatalf("checker targets %+v, want one %+v", live.checked, want)
	}
}

// TestReencryptOnlineRefusedMappingLeavesAStaleCopy checks that the online
// preflight reads the header without repairing a stale copy: a refused
// mapping leaves the volume byte for byte, its stale copy included.
func TestReencryptOnlineRefusedMappingLeavesAStaleCopy(t *testing.T) {
	f := rotFixture(t, 512)
	secondary, _, err := readSecondaryHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	area := int64(secondary.HeaderOffset) // #nosec G115 -- a legal header area size
	staleCopyAt(func(area int64) int64 { return area })(t, f.path, area)
	before := readFileBytes(t, f.path)
	live := &fakeLive{checkErr: errors.New("the mapping is not the device's sole holder")}
	live.install(t)
	v := rotOpen(t, f.path, onlineSys(reencTestSys()))
	if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)}); !errors.Is(err, live.checkErr) {
		t.Fatalf("Reencrypt with a refused mapping: %v, want the checker's error", err)
	}
	if !bytes.Equal(readFileBytes(t, f.path), before) {
		t.Fatal("a refused online Reencrypt repaired the stale header copy")
	}
}

// TestReencryptOnlineInvalidParametersLeaveAStaleCopy: with a mapping that
// passes, a wrong keyslot credential or an unsupported cipher is refused
// before any write, the stale header copy included.
func TestReencryptOnlineInvalidParametersLeaveAStaleCopy(t *testing.T) {
	for name, p := range map[string]func(t *testing.T) ReencryptParams{
		"wrong credential": func(t *testing.T) ReencryptParams {
			return ReencryptParams{Keyslots: []ReencryptKeyslot{{Slot: 0, Pass: txnPassphrase(t, "not it")}}}
		},
		"unsupported cipher": func(t *testing.T) ReencryptParams {
			return ReencryptParams{Cipher: "serpent-xts-plain64", Keyslots: rotSlot0(t)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := rotFixture(t, 512)
			secondary, _, err := readSecondaryHeaderForTest(f.path)
			if err != nil {
				t.Fatal(err)
			}
			area := int64(secondary.HeaderOffset) // #nosec G115 -- a legal header area size
			staleCopyAt(func(area int64) int64 { return area })(t, f.path, area)
			before := readFileBytes(t, f.path)
			live := &fakeLive{}
			live.install(t)
			v := rotOpen(t, f.path, onlineSys(reencTestSys()))
			params := p(t)
			params.Mapping = onVol
			if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), params); err == nil {
				t.Fatal("Reencrypt with invalid parameters succeeded")
			}
			if !bytes.Equal(readFileBytes(t, f.path), before) {
				t.Fatal("a refused online Reencrypt repaired the stale header copy")
			}
		})
	}
}

// TestResumeReencryptOnlineWrongPassphraseLeavesAStaleCopy: with a mapping
// that passes, a resume whose passphrase opens no keyslot is refused before
// any write, the stale header copy included.
func TestResumeReencryptOnlineWrongPassphraseLeavesAStaleCopy(t *testing.T) {
	f := rotFixture(t, 512)
	first := &fakeLive{}
	first.install(t)
	v := rotOpen(t, f.path, onlineSys(crashSys("write the post-zone header", 0)))
	if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)}); !errors.Is(err, errReencTestCrash) {
		t.Fatalf("Reencrypt: %v, want the injected crash", err)
	}
	secondary, _, err := readSecondaryHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	area := int64(secondary.HeaderOffset) // #nosec G115 -- a legal header area size
	stale := readAreaBytes(t, f.path, area, area)
	again := &fakeLive{}
	again.install(t)
	v2 := rotOpen(t, f.path, onlineSys(crashSys("write the post-zone header", 1)))
	if _, err := v2.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{Mapping: onVol}); !errors.Is(err, errReencTestCrash) {
		t.Fatalf("ResumeReencrypt: %v, want the injected crash", err)
	}
	writeBytesAt(t, f.path, area, stale)
	before := readFileBytes(t, f.path)

	live := &fakeLive{}
	live.install(t)
	v3 := rotOpen(t, f.path, onlineSys(reencTestSys()))
	if _, err := v3.ResumeReencrypt(context.Background(), txnPassphrase(t, "not it"), ReencryptParams{Mapping: onVol}); err == nil {
		t.Fatal("ResumeReencrypt with a wrong passphrase succeeded")
	}
	if !bytes.Equal(readFileBytes(t, f.path), before) {
		t.Fatal("a refused online ResumeReencrypt repaired the stale header copy")
	}
}

// TestResumeReencryptOnlineAfterAKillBetweenTheCopies resumes a run killed
// after its primary checkpoint and before the secondary's: the secondary
// still holds an earlier reencryption header. The resume repairs it with
// the reencryption requirement kept and finishes the run.
func TestResumeReencryptOnlineAfterAKillBetweenTheCopies(t *testing.T) {
	f := rotFixture(t, 512)
	first := &fakeLive{}
	first.install(t)
	v := rotOpen(t, f.path, onlineSys(crashSys("write the post-zone header", 0)))
	if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)}); !errors.Is(err, errReencTestCrash) {
		t.Fatalf("Reencrypt: %v, want the injected crash", err)
	}
	secondary, _, err := readSecondaryHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	area := int64(secondary.HeaderOffset) // #nosec G115 -- a legal header area size
	stale := readAreaBytes(t, f.path, area, area)

	again := &fakeLive{}
	again.install(t)
	v2 := rotOpen(t, f.path, onlineSys(crashSys("write the post-zone header", 1)))
	if _, err := v2.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{Mapping: onVol}); !errors.Is(err, errReencTestCrash) {
		t.Fatalf("ResumeReencrypt: %v, want the injected crash", err)
	}
	writeBytesAt(t, f.path, area, stale)
	primary, _, err := readHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if old, _, err := readSecondaryHeaderForTest(f.path); err != nil || old.SequenceID >= primary.SequenceID {
		t.Fatalf("the secondary is not an earlier copy (%v)", err)
	}

	live := &fakeLive{}
	live.install(t)
	v3 := rotOpen(t, f.path, onlineSys(reencTestSys()))
	nk, err := v3.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{Mapping: onVol})
	if err != nil {
		t.Fatalf("ResumeReencrypt after a kill between the copies: %v", err)
	}
	defer nk.Destroy()
	rotCheck(t, f, rotKeyBytes(t, nk), conformancePassphrase)
	p, _, err := readHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if s, _, err := readSecondaryHeaderForTest(f.path); err != nil || s.SequenceID != p.SequenceID {
		t.Fatalf("the copies differ after the resume (%v)", err)
	}
}

// TestStaleReencryptCopyIsRepairedOnlyByTheVerifiedRunner: with a kill
// between the two copy writes of a checkpoint, another exclusive operation
// (a keyslot removal, refused on a volume in reencryption) leaves the stale
// copy as it is: only the runner, after verifying the recorded state,
// repairs it.
func TestStaleReencryptCopyIsRepairedOnlyByTheVerifiedRunner(t *testing.T) {
	f := rotFixture(t, 512)
	first := &fakeLive{}
	first.install(t)
	v := rotOpen(t, f.path, onlineSys(crashSys("write the post-zone header", 0)))
	if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)}); !errors.Is(err, errReencTestCrash) {
		t.Fatalf("Reencrypt: %v, want the injected crash", err)
	}
	secondary, _, err := readSecondaryHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	area := int64(secondary.HeaderOffset) // #nosec G115 -- a legal header area size
	stale := readAreaBytes(t, f.path, area, area)
	again := &fakeLive{}
	again.install(t)
	v2 := rotOpen(t, f.path, onlineSys(crashSys("write the post-zone header", 1)))
	if _, err := v2.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{Mapping: onVol}); !errors.Is(err, errReencTestCrash) {
		t.Fatalf("ResumeReencrypt: %v, want the injected crash", err)
	}
	writeBytesAt(t, f.path, area, stale)
	before := readFileBytes(t, f.path)

	v3 := rotOpen(t, f.path, reencTestSys())
	if err := v3.RemoveKeyslot(context.Background(), 1); err == nil {
		t.Fatal("RemoveKeyslot on a volume in reencryption succeeded")
	}
	if !bytes.Equal(before, readFileBytes(t, f.path)) {
		t.Fatal("a refused keyslot operation repaired the copy of a volume in reencryption")
	}
}

// TestReencryptOnlineRefusesAShortFixedSegment checks that a fixed-length
// segment shorter than the rest of the device is refused before any write:
// the run's backup-final segment is dynamic and would map a longer length.
func TestReencryptOnlineRefusesAShortFixedSegment(t *testing.T) {
	f := rotFixture(t, 512)
	hdr, m, err := readHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	seg := m.Segments["0"]
	offset, err := strconv.ParseUint(seg.Offset, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(f.path)
	if err != nil {
		t.Fatal(err)
	}
	seg.Size = strconv.FormatUint(uint64(st.Size())-offset-4096, 10) // #nosec G115 -- a test image size
	if err := writeHeaderForTest(f.path, hdr, m); err != nil {
		t.Fatal(err)
	}
	before := readFileBytes(t, f.path)
	live := &fakeLive{}
	live.install(t)
	v := rotOpen(t, f.path, onlineSys(reencTestSys()))
	_, err = v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)})
	if !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "fixed-length") {
		t.Fatalf("Reencrypt of a short fixed segment: %v, want ErrUnsupported", err)
	}
	if live.opened != 0 || len(live.checked) != 0 {
		t.Fatalf("the mapping was checked %d and opened %d times", len(live.checked), live.opened)
	}
	if !bytes.Equal(readFileBytes(t, f.path), before) {
		t.Fatal("a refused online Reencrypt changed the volume")
	}
}

// TestResumeReencryptOnlineRefusedMappingLeavesTheHeader checks the mapping
// before a resume writes anything: the interrupted header stays as it was.
func TestResumeReencryptOnlineRefusedMappingLeavesTheHeader(t *testing.T) {
	f := rotFixture(t, 512)
	live := &fakeLive{}
	live.install(t)
	v := rotOpen(t, f.path, onlineSys(reencTestSys()))
	// Interrupt the rotation after its init header: the first suspend fails.
	live.suspendErr = errors.New("suspend refused")
	if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)}); err == nil {
		t.Fatal("Reencrypt with a failing suspend succeeded")
	}
	if live.closed != live.opened {
		t.Fatalf("a failed run opened the mapping %d times and released it %d times", live.opened, live.closed)
	}
	before := readFileBytes(t, f.path)
	live.suspendErr = nil
	live.checkErr = errors.New("another volume's mapping")
	opened := live.opened
	v2 := rotOpen(t, f.path, onlineSys(reencTestSys()))
	_, err := v2.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{Mapping: onVol})
	if !errors.Is(err, live.checkErr) {
		t.Fatalf("ResumeReencrypt with a refused mapping: %v, want the checker's error", err)
	}
	if live.opened != opened {
		t.Fatal("the driver was opened after the checker refused the resume")
	}
	if !bytes.Equal(readFileBytes(t, f.path), before) {
		t.Fatal("a refused online ResumeReencrypt changed the volume")
	}
}

// TestReencryptOnlineCheckTellsAFreshStartFromARecovery: a fresh Reencrypt
// asks the checker with Resume unset, so a suspended mapping is refused
// before the init write; ResumeReencrypt asks with Resume set.
func TestReencryptOnlineCheckTellsAFreshStartFromARecovery(t *testing.T) {
	f := rotFixture(t, 512)
	live := &fakeLive{}
	live.install(t)
	v := rotOpen(t, f.path, onlineSys(reencTestSys()))
	live.suspendErr = errors.New("suspend refused")
	if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)}); err == nil {
		t.Fatal("Reencrypt with a failing suspend succeeded")
	}
	live.suspendErr = nil
	v2 := rotOpen(t, f.path, onlineSys(reencTestSys()))
	nk, err := v2.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{Mapping: onVol})
	if err != nil {
		t.Fatalf("ResumeReencrypt: %v", err)
	}
	nk.Destroy()
	if len(live.checked) != 2 || live.checked[0].Resume || !live.checked[1].Resume {
		t.Fatalf("checked targets %+v, want a fresh start then a recovery", live.checked)
	}
}

// An online run needs a block device: a file that is not one is refused.
func TestReencryptOnlineNeedsABlockDevice(t *testing.T) {
	f := rotFixture(t, 512)
	live := &fakeLive{}
	live.install(t)
	sys := reencTestSys()
	sys.blockDeviceOf = func(*os.File) (uint64, error) { return 0, errors.New("not a block device") }
	v := rotOpen(t, f.path, sys)
	if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)}); err == nil || live.opened != 0 {
		t.Fatalf("Reencrypt online of a regular file: %v (driver opened %d times)", err, live.opened)
	}
}

// TestReencryptOnlinePinsTheMappingBeforeTheHeader: a mapping that cannot be
// pinned is refused before a keyslot or a header copy changes, and a run that
// starts drives the mapping it pinned then, opened once with the layout of the
// header it wrote.
func TestReencryptOnlinePinsTheMappingBeforeTheHeader(t *testing.T) {
	t.Run("pin fails", func(t *testing.T) {
		f := rotFixture(t, 512)
		before := readFileBytes(t, f.path)
		live := &fakeLive{openErr: errors.New("the mapping's node is another device")}
		live.install(t)
		v := rotOpen(t, f.path, onlineSys(reencTestSys()))
		if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)}); !errors.Is(err, live.openErr) {
			t.Fatalf("Reencrypt with a mapping it cannot pin: %v, want the driver's error", err)
		}
		if live.opened != 1 {
			t.Fatalf("the driver was opened %d times, want 1", live.opened)
		}
		if !bytes.Equal(readFileBytes(t, f.path), before) {
			t.Fatal("a rotation that could not pin its mapping changed the volume")
		}
	})
	t.Run("start fails", func(t *testing.T) {
		f := rotFixture(t, 512)
		live := &fakeLive{}
		live.install(t)
		v := rotOpen(t, f.path, onlineSys(crashSys("write the reencryption init header", 0)))
		if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Keyslots: rotSlot0(t)}); !errors.Is(err, errReencTestCrash) {
			t.Fatalf("Reencrypt: %v, want the injected crash", err)
		}
		if live.opened != 1 || live.closed != 1 || len(live.calls) != 0 {
			t.Fatalf("opened %d, closed %d, calls %v; want the pin taken and released with no call", live.opened, live.closed, live.calls)
		}
	})
	t.Run("layout", func(t *testing.T) {
		f := rotFixture(t, 512)
		live := &fakeLive{suspendErr: errors.New("stop here")}
		live.install(t)
		sys := onlineSys(reencTestSys())
		sys.fipsMode = func() fips.Mode { return fips.Mode(false) }
		v := rotOpen(t, f.path, sys)
		if _, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Cipher: "aes-cbc-essiv:sha256", Keyslots: rotSlot0(t)}); !errors.Is(err, live.suspendErr) {
			t.Fatalf("Reencrypt: %v, want the suspend's error", err)
		}
		pinned := live.layout
		again := &fakeLive{suspendErr: live.suspendErr}
		again.install(t)
		if _, err := v.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{Mapping: onVol}); !errors.Is(err, live.suspendErr) {
			t.Fatalf("ResumeReencrypt: %v, want the suspend's error", err)
		}
		got := again.layout
		for _, l := range []*reencryptlive.Layout{&pinned, &got} {
			l.Old.Key, l.New.Key, l.Resume = nil, nil, false
		}
		if fmt.Sprint(pinned) != fmt.Sprint(got) || pinned.New.Cipher != "aes-cbc-essiv:sha256" {
			t.Fatalf("layout pinned before the header %+v, layout of the header %+v", pinned, got)
		}
	})
}

// TestReencryptOnlineChecksTheDestinationFirst: a kernel that serves the
// current cipher and not the destination's refuses the rotation before it is
// committed, and a resumed one before it touches the mapping or the volume.
func TestReencryptOnlineChecksTheDestinationFirst(t *testing.T) {
	refused := errors.New("the kernel has no such cipher")
	check := func(t *testing.T, f *reencFixture, before []byte, live *fakeLive, err error) {
		t.Helper()
		if !errors.Is(err, refused) {
			t.Fatalf("a destination the kernel refuses: %v, want the load's error", err)
		}
		if live.opened != 1 || live.destChecks != 1 || live.closed != 1 || len(live.calls) != 0 {
			t.Fatalf("opened %d, checked %d, closed %d, calls %v; want one check on a mapping then released untouched",
				live.opened, live.destChecks, live.closed, live.calls)
		}
		if !bytes.Equal(readFileBytes(t, f.path), before) {
			t.Fatal("a refused destination changed the volume")
		}
	}
	t.Run("start", func(t *testing.T) {
		f := rotFixture(t, 512)
		before := readFileBytes(t, f.path)
		live := &fakeLive{destErr: refused}
		live.install(t)
		sys := onlineSys(reencTestSys())
		sys.fipsMode = func() fips.Mode { return fips.Mode(false) }
		v := rotOpen(t, f.path, sys)
		_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Mapping: onVol, Cipher: "aes-cbc-essiv:sha256", Keyslots: rotSlot0(t)})
		check(t, f, before, live, err)
	})
	t.Run("resume", func(t *testing.T) {
		f := newReencFixture(t, 512)
		if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
			t.Fatalf("start: %v", err)
		}
		before := readFileBytes(t, f.path)
		live := &fakeLive{destErr: refused}
		live.install(t)
		check(t, f, before, live, f.runOnline(t, reencTestSys()))
	})
}
