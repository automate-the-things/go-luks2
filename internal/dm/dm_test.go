// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package dm

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/anatol/devmapper.go"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/internal/clock"
	"github.com/jeremyhahn/go-luks2/internal/errs"
)

func TestCreateTargetRefusesANameTheIoctlWouldCut(t *testing.T) {
	if _, err := CreateTarget(context.Background(), strings.Repeat("n", 128), "u"); !errors.Is(err, ErrNameTooLong) {
		t.Fatalf("CreateTarget with an oversized name = %v, want ErrNameTooLong", err)
	}
	if _, err := CreateTarget(context.Background(), "n", strings.Repeat("u", 129)); !errors.Is(err, ErrNameTooLong) {
		t.Fatalf("CreateTarget with an oversized UUID = %v, want ErrNameTooLong", err)
	}
	if _, err := CreateTarget(context.Background(), "n\x00ame", "uuid"); !errors.Is(err, ErrNameTooLong) {
		t.Fatalf("CreateTarget with an embedded NUL in the name = %v, want ErrNameTooLong", err)
	}
	if _, err := CreateTarget(context.Background(), "name", "uu\x00id"); !errors.Is(err, ErrNameTooLong) {
		t.Fatalf("CreateTarget with an embedded NUL in the UUID = %v, want ErrNameTooLong", err)
	}
}

func TestCreateTargetHonoursACanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CreateTarget(ctx, "name", "uuid"); !errors.Is(err, context.Canceled) {
		t.Fatalf("CreateTarget on a canceled context = %v, want context.Canceled", err)
	}
}

func TestRetryWhileBusySucceedsOnTheFirstAttemptWithoutWaiting(t *testing.T) {
	clk := clock.NewFake(t)
	calls := 0
	attempts, err := RetryWhileBusy(context.Background(), clk, func() error {
		calls++
		return nil
	})
	if err != nil {
		t.Fatalf("RetryWhileBusy = %v, want success", err)
	}
	if attempts != 1 || calls != 1 {
		t.Fatalf("RetryWhileBusy ran %d/%d times, want exactly one attempt", attempts, calls)
	}
}

func TestRetryWhileBusyRidesOutATransientHold(t *testing.T) {
	clk := clock.NewFake(t)
	calls := 0
	attempts, err := RetryWhileBusy(context.Background(), clk, func() error {
		calls++
		if calls <= 2 {
			return os.NewSyscallError("dm ioctl", unix.EBUSY)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RetryWhileBusy = %v, want success once the hold clears", err)
	}
	if attempts != 3 {
		t.Fatalf("RetryWhileBusy attempts = %d, want 3", attempts)
	}
}

func TestRetryWhileBusyGivesUpAtTheBudget(t *testing.T) {
	clk := clock.NewFake(t)
	attempts, err := RetryWhileBusy(context.Background(), clk, func() error {
		return os.NewSyscallError("dm ioctl", unix.EBUSY)
	})
	if !errors.Is(err, unix.EBUSY) {
		t.Fatalf("RetryWhileBusy = %v, want a wrapped EBUSY after the budget is spent", err)
	}
	if attempts < 2 {
		t.Fatalf("RetryWhileBusy attempts = %d, want more than one attempt before giving up", attempts)
	}
}

// The documented budget for a transient hold: 3 seconds in total, starting at
// a 20 ms wait and doubling, with the last wait clipped to what is left.
func TestRetryWhileBusyBacksOffFromTwentyMillisecondsWithinThreeSeconds(t *testing.T) {
	if RemoveRetryBudget != 3*time.Second || RemoveRetryInitialDelay != 20*time.Millisecond {
		t.Fatalf("retry budget = %v from %v, want 3s from 20ms", RemoveRetryBudget, RemoveRetryInitialDelay)
	}
	clk := clock.NewFake(t)
	attempts, _ := RetryWhileBusy(context.Background(), clk, func() error {
		return os.NewSyscallError("dm ioctl", unix.EBUSY)
	})
	waits := clk.Waits()
	if len(waits) != attempts-1 {
		t.Fatalf("waits = %d for %d attempts, want one wait between each pair", len(waits), attempts)
	}
	want := RemoveRetryInitialDelay
	var total time.Duration
	for i, w := range waits {
		if i < len(waits)-1 && w != want {
			t.Fatalf("wait %d = %v, want %v (doubling from %v)", i, w, want, RemoveRetryInitialDelay)
		}
		if i == len(waits)-1 && (w <= 0 || w > want) {
			t.Fatalf("last wait = %v, want the remainder, at most %v", w, want)
		}
		total += w
		want *= 2
	}
	if total != RemoveRetryBudget || clk.Elapsed() != RemoveRetryBudget {
		t.Fatalf("waited %v (elapsed %v), want exactly the %v budget", total, clk.Elapsed(), RemoveRetryBudget)
	}
}

func TestRetryWhileBusyDoesNotRetryWhatCannotClear(t *testing.T) {
	clk := clock.NewFake(t)
	sentinel := errors.New("not EBUSY")
	calls := 0
	_, err := RetryWhileBusy(context.Background(), clk, func() error {
		calls++
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("RetryWhileBusy = %v, want the non-EBUSY error unchanged", err)
	}
	if calls != 1 {
		t.Fatalf("RetryWhileBusy called attempt %d times for a non-EBUSY failure, want exactly one", calls)
	}
}

// TestRetryWhileBusyCancelledDuringWaitReturnsCtxErr is D.2's "dm busy-retry"
// row: a ctx canceled while the backoff is waiting out an EBUSY hold
// surfaces ctx.Err() rather than the wrapped EBUSY, and attempt is not run
// again afterward.
func TestRetryWhileBusyCancelledDuringWaitReturnsCtxErr(t *testing.T) {
	clk := clock.NewFake(t)
	ctx, cancel := context.WithCancel(context.Background())
	clk.OnWait(func(time.Time) { cancel() })

	calls := 0
	attempts, err := RetryWhileBusy(ctx, clk, func() error {
		calls++
		return os.NewSyscallError("dm ioctl", unix.EBUSY)
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RetryWhileBusy canceled mid-wait = %v, want context.Canceled", err)
	}
	if attempts != 1 || calls != 1 {
		t.Fatalf("RetryWhileBusy ran %d/%d attempts after cancellation, want exactly one", attempts, calls)
	}
}

func TestPollUntilReturnsAsSoonAsDoneIsTrue(t *testing.T) {
	clk := clock.NewFake(t)
	calls := 0
	if met, err := PollUntil(context.Background(), clk, time.Second, time.Millisecond, func() bool { calls++; return true }); err != nil || !met {
		t.Fatalf("PollUntil = %v, %v, want true, nil on the first check", met, err)
	}
	if calls != 1 {
		t.Fatalf("PollUntil checked done %d times, want exactly one", calls)
	}
}

func TestPollUntilGivesUpAtTheDeadline(t *testing.T) {
	clk := clock.NewFake(t)
	if met, err := PollUntil(context.Background(), clk, time.Second, 10*time.Millisecond, func() bool { return false }); met || err != nil {
		t.Fatalf("PollUntil = %v, %v, want false, nil when done never succeeds", met, err)
	}
}

// TestPollUntilCancelledDuringWaitReturnsCtxErr is D.2's "/dev/mapper
// readiness, node placement" row: a ctx canceled between polls stops the
// wait and reports ctx.Err(), and done is not consulted again afterward.
func TestPollUntilCancelledDuringWaitReturnsCtxErr(t *testing.T) {
	clk := clock.NewFake(t)
	ctx, cancel := context.WithCancel(context.Background())
	clk.OnWait(func(time.Time) { cancel() })

	calls := 0
	met, err := PollUntil(ctx, clk, time.Second, 10*time.Millisecond, func() bool { calls++; return false })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("PollUntil canceled mid-wait = %v, %v, want ctx.Canceled", met, err)
	}
	if met {
		t.Fatal("PollUntil canceled mid-wait reported met = true")
	}
	if calls != 1 {
		t.Fatalf("PollUntil checked done %d times after cancellation, want exactly one", calls)
	}
}

func TestNodePathMapperPathAndMapperDir(t *testing.T) {
	if got, want := NodePath("/dev", 7), "/dev/dm-7"; got != want {
		t.Errorf("NodePath = %q, want %q", got, want)
	}
	if got, want := MapperPath("/dev", "cryptroot"), "/dev/mapper/cryptroot"; got != want {
		t.Errorf("MapperPath = %q, want %q", got, want)
	}
	if got, want := MapperDir("/dev"), "/dev/mapper"; got != want {
		t.Errorf("MapperDir = %q, want %q", got, want)
	}
}

func TestIsOurNodeTreatsNilInfoAndStatFailureAsNotOurs(t *testing.T) {
	rdev := func(path string) (uint64, error) { return 0, os.ErrNotExist }
	if IsOurNode(rdev, "/dev/dm-3", nil) {
		t.Fatal("IsOurNode = true for nil info, want false")
	}
	okRdev := func(path string) (uint64, error) { return unix.Mkdev(250, 3), nil }
	if IsOurNode(okRdev, "/dev/dm-3", nil) {
		t.Fatal("IsOurNode = true for nil info even with a resolvable path, want false")
	}
	info := &devmapper.DeviceInfo{DevNo: unix.Mkdev(250, 3)}
	if IsOurNode(rdev, "/dev/dm-3", info) {
		t.Fatal("IsOurNode = true when the node cannot be stat'd, want false")
	}
}

// A node is this mapping's only when its device number is the one
// device-mapper reports for the target, including a minor above 255.
func TestIsOurNodeMatchesOnlyTheTargetsDeviceNumber(t *testing.T) {
	info := &devmapper.DeviceInfo{DevNo: unix.Mkdev(253, 300)}
	for _, tc := range []struct {
		name string
		rdev uint64
		want bool
	}{
		{"same device", unix.Mkdev(253, 300), true},
		{"another minor", unix.Mkdev(253, 44), false},
		{"another major", unix.Mkdev(254, 300), false},
	} {
		got := IsOurNode(func(string) (uint64, error) { return tc.rdev, nil }, "/dev/dm-300", info)
		if got != tc.want {
			t.Errorf("%s: IsOurNode = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestIsDanglingSymlink(t *testing.T) {
	dir := t.TempDir()

	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(dir, "live")
	if err := os.Symlink(target, live); err != nil {
		t.Fatal(err)
	}
	if IsDanglingSymlink(live) {
		t.Error("IsDanglingSymlink = true for a symlink whose target exists, want false")
	}

	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "gone"), dangling); err != nil {
		t.Fatal(err)
	}
	if !IsDanglingSymlink(dangling) {
		t.Error("IsDanglingSymlink = false for a symlink whose target is gone, want true")
	}

	if IsDanglingSymlink(target) {
		t.Error("IsDanglingSymlink = true for a regular file, want false")
	}
	if IsDanglingSymlink(filepath.Join(dir, "absent")) {
		t.Error("IsDanglingSymlink = true for a path that does not exist, want false")
	}
}

func TestIsNoSuchDevice(t *testing.T) {
	if !IsNoSuchDevice(unix.ENXIO) {
		t.Error("IsNoSuchDevice(ENXIO) = false, want true")
	}
	if !IsNoSuchDevice(unix.ENODEV) {
		t.Error("IsNoSuchDevice(ENODEV) = false, want true")
	}
	if IsNoSuchDevice(unix.ENOENT) {
		t.Error("IsNoSuchDevice(ENOENT) = true, want false (see the doc comment: ENOENT is not the kernel's answer for an unknown dm target)")
	}
	if IsNoSuchDevice(unix.EPERM) {
		t.Error("IsNoSuchDevice(EPERM) = true, want false")
	}
}

func TestRemoveMappingNodesRemovesOnlyMatchingNodes(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "mapper"), 0o750); err != nil {
		t.Fatal(err)
	}

	info := &devmapper.DeviceInfo{DevNo: unix.Mkdev(250, 3)}
	mapperPath := MapperPath(dir, "ours")
	if err := os.WriteFile(mapperPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dmPath := NodePath(dir, 3)
	if err := os.WriteFile(dmPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// blockNodeRdev reports the mapper entry as ours and the dm node as
	// somebody else's, so only the mapper entry should be removed.
	rdev := func(path string) (uint64, error) {
		if path == mapperPath {
			return info.DevNo, nil
		}
		return unix.Mkdev(1, 2), nil
	}
	RemoveMappingNodes(context.Background(), dir, rdev, "ours", info)

	if _, err := os.Lstat(mapperPath); !os.IsNotExist(err) {
		t.Errorf("the matching mapper entry survived removal: %v", err)
	}
	if _, err := os.Lstat(dmPath); err != nil {
		t.Errorf("a non-matching dm node was removed: %v", err)
	}
}

func TestRemoveMappingNodesRemovesADanglingMapperSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "mapper"), 0o750); err != nil {
		t.Fatal(err)
	}
	mapperPath := MapperPath(dir, "stale")
	if err := os.Symlink(filepath.Join(dir, "gone"), mapperPath); err != nil {
		t.Fatal(err)
	}
	rdev := func(path string) (uint64, error) { return 0, os.ErrNotExist }

	RemoveMappingNodes(context.Background(), dir, rdev, "stale", nil)

	if _, err := os.Lstat(mapperPath); !os.IsNotExist(err) {
		t.Errorf("the dangling symlink survived removal: %v", err)
	}
}

func TestPlaceNodeReplacesAStaleSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node")
	if err := os.Symlink(filepath.Join(dir, "old-target"), path); err != nil {
		t.Fatal(err)
	}

	created := false
	err := PlaceNode(context.Background(), path, func(tmp string) error {
		created = true
		return os.WriteFile(tmp, []byte("new"), 0o600)
	})
	if err != nil {
		t.Fatalf("PlaceNode = %v, want success replacing a stale symlink", err)
	}
	if !created {
		t.Fatal("PlaceNode did not call create")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "new" {
		t.Fatalf("PlaceNode left %q, %v; want the new content in place", got, err)
	}
}

func TestPlaceNodeRefusesToReplaceSomethingElses(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "control")
	if err := os.WriteFile(path, []byte("not ours"), 0o600); err != nil {
		t.Fatal(err)
	}

	created := false
	err := PlaceNode(context.Background(), path, func(string) error { created = true; return nil })
	if !errors.Is(err, ErrNodeUnverified) {
		t.Fatalf("PlaceNode over a regular file = %v, want ErrNodeUnverified", err)
	}
	if created {
		t.Fatal("PlaceNode called create before refusing a non-stale entry")
	}
}

func TestPlaceNodePropagatesACreateFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node")
	sentinel := errors.New("create failed")

	if err := PlaceNode(context.Background(), path, func(string) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("PlaceNode = %v, want the create error unchanged", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Error("PlaceNode left an entry behind after create failed")
	}
}

// integritySuperblock builds a dm-integrity superblock sector.
func integritySuperblock(version uint8, tag uint16, sectors uint64, flags uint32, log2 uint8) []byte {
	b := make([]byte, IntegritySuperblockSize)
	copy(b, integrityMagic)
	b[8] = version
	binary.LittleEndian.PutUint16(b[10:], tag)
	binary.LittleEndian.PutUint64(b[16:], sectors)
	binary.LittleEndian.PutUint32(b[24:], flags)
	b[28] = log2
	return b
}

func TestParseIntegritySuperblock(t *testing.T) {
	sb, err := ParseIntegritySuperblock(integritySuperblock(5, 32, 1896, IntegrityFlagFixedPadding, 3), 4096)
	if err != nil {
		t.Fatalf("ParseIntegritySuperblock: %v", err)
	}
	want := IntegritySuperblock{Version: 5, TagBytes: 32, ProvidedDataSectors: 1896, Flags: IntegrityFlagFixedPadding, Log2SectorsPerBlock: 3}
	if sb != want || sb.BlockSize() != 4096 {
		t.Fatalf("superblock = %+v (block %d), want %+v (block 4096)", sb, sb.BlockSize(), want)
	}

	bad := integritySuperblock(5, 32, 1896, 0, 0)
	copy(bad, "integrX\x00")
	refusals := map[string]struct {
		b   []byte
		max uint64
	}{
		"short":               {make([]byte, 16), 4096},
		"bad magic":           {bad, 4096},
		"version 0":           {integritySuperblock(0, 32, 1896, 0, 0), 4096},
		"version 7":           {integritySuperblock(7, 32, 1896, 0, 0), 4096},
		"zero tag":            {integritySuperblock(5, 0, 1896, 0, 0), 4096},
		"block past 4 KiB":    {integritySuperblock(5, 32, 1896, 0, 4), 4096},
		"zero data sectors":   {integritySuperblock(5, 32, 0, 0, 0), 4096},
		"sectors past area":   {integritySuperblock(5, 32, 4097, 0, 0), 4096},
		"sectors near uint64": {integritySuperblock(5, 32, ^uint64(0), 0, 0), 4096},
	}
	for name, tc := range refusals {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseIntegritySuperblock(tc.b, tc.max); !errors.Is(err, errs.ErrInvalidHeader) {
				t.Fatalf("ParseIntegritySuperblock = %v, want ErrInvalidHeader", err)
			}
		})
	}
}

func TestIntegrityTableParams(t *testing.T) {
	tests := []struct {
		table IntegrityTable
		want  string
	}{
		{IntegrityTable{Length: 1896, BackendDevice: "7:0", BackendOffset: 32768, TagBytes: 32, BlockSize: 512},
			"7:0 32768 32 J 1 block_size:512"},
		{IntegrityTable{Length: 1896, BackendDevice: "7:1", BackendOffset: 32768, TagBytes: 32, BlockSize: 4096, AllowDiscards: true, FixPadding: true, FixHMAC: true},
			"7:1 32768 32 J 4 block_size:4096 allow_discards fix_padding fix_hmac"},
	}
	for _, tt := range tests {
		if got := tt.table.Params(); got != tt.want {
			t.Errorf("Params() = %q, want %q", got, tt.want)
		}
	}
}

func TestIntegrityLoadRequestLayout(t *testing.T) {
	table := IntegrityTable{Length: 1896, BackendDevice: "7:0", BackendOffset: 32768, TagBytes: 32, BlockSize: 512, FixPadding: true}
	buf, err := integrityLoadRequest("vol_dif", table)
	if err != nil {
		t.Fatalf("integrityLoadRequest: %v", err)
	}
	if len(buf)%8 != 0 || len(buf) <= unix.SizeofDmIoctl+unix.SizeofDmTargetSpec {
		t.Fatalf("request is %d bytes", len(buf))
	}
	le := binary.LittleEndian
	if got := le.Uint32(buf[12:]); got != uint32(len(buf)) {
		t.Errorf("data_size = %d, want %d", got, len(buf))
	}
	if got := le.Uint32(buf[16:]); got != unix.SizeofDmIoctl {
		t.Errorf("data_start = %d, want %d", got, unix.SizeofDmIoctl)
	}
	if got := le.Uint32(buf[20:]); got != 1 {
		t.Errorf("target_count = %d, want 1", got)
	}
	if name := string(buf[48 : 48+len("vol_dif")+1]); name != "vol_dif\x00" {
		t.Errorf("name = %q", name)
	}
	spec := buf[unix.SizeofDmIoctl:]
	if got := le.Uint64(spec[8:]); got != 1896 {
		t.Errorf("length = %d sectors, want 1896", got)
	}
	if typ := string(spec[24:34]); typ != "integrity\x00" {
		t.Errorf("target type = %q", typ)
	}
	params := string(spec[unix.SizeofDmTargetSpec:])
	if want := table.Params() + "\x00"; !strings.HasPrefix(params, want) || strings.Trim(params[len(want):], "\x00") != "" {
		t.Errorf("params = %q, want %q NUL-padded", params, want)
	}

	if _, err := integrityLoadRequest(strings.Repeat("n", 128), table); !errors.Is(err, ErrNameTooLong) {
		t.Errorf("a 128-byte name = %v, want ErrNameTooLong", err)
	}
	if _, err := integrityLoadRequest("vol_dif", IntegrityTable{BackendDevice: "7:0"}); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Errorf("a zero length = %v, want ErrInvalidArgument", err)
	}
	if _, err := integrityLoadRequest("vol_dif", IntegrityTable{Length: 8, BackendDevice: "7:0\x00"}); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Errorf("a NUL in the parameters = %v, want ErrInvalidArgument", err)
	}
}

func TestIntegrityLoadRequestRefusesAnOverlongParameterString(t *testing.T) {
	table := IntegrityTable{Length: 8, BackendDevice: strings.Repeat("7", maxIntegrityParamLen+1), TagBytes: 32, BlockSize: 512}
	if _, err := integrityLoadRequest("vol_dif", table); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("an over-long parameter string = %v, want ErrInvalidArgument", err)
	}
}

// The encoding/binary marshaling must produce the kernel's C layout: the
// same sizes as unix.SizeofDmIoctl / unix.SizeofDmTargetSpec and every field
// at its C offset.
func TestDmStructsMarshalToTheKernelLayout(t *testing.T) {
	if got := binary.Size(unix.DmIoctl{}); got != unix.SizeofDmIoctl {
		t.Fatalf("binary.Size(DmIoctl) = %d, want %d", got, unix.SizeofDmIoctl)
	}
	if got := binary.Size(unix.DmTargetSpec{}); got != unix.SizeofDmTargetSpec {
		t.Fatalf("binary.Size(DmTargetSpec) = %d, want %d", got, unix.SizeofDmTargetSpec)
	}
	req := unix.DmIoctl{Version: [3]uint32{4, 0, 0}, Data_size: 0x11223344, Data_start: unix.SizeofDmIoctl,
		Target_count: 1, Flags: 0x55, Dev: 0x0102030405060708}
	copy(req.Name[:], "name")
	copy(req.Uuid[:], "uuid")
	var b bytes.Buffer
	if err := binary.Write(&b, binary.NativeEndian, &req); err != nil {
		t.Fatal(err)
	}
	raw := b.Bytes()
	ne := binary.NativeEndian
	if ne.Uint32(raw[0:]) != 4 || ne.Uint32(raw[12:]) != 0x11223344 || ne.Uint32(raw[16:]) != unix.SizeofDmIoctl ||
		ne.Uint32(raw[20:]) != 1 || ne.Uint32(raw[28:]) != 0x55 || ne.Uint64(raw[40:]) != 0x0102030405060708 {
		t.Fatalf("dm_ioctl header fields not at their C offsets: % x", raw[:48])
	}
	if string(raw[48:52]) != "name" || string(raw[176:180]) != "uuid" {
		t.Fatalf("dm_ioctl name/uuid not at their C offsets")
	}
	var back unix.DmIoctl
	if err := binary.Read(bytes.NewReader(raw), binary.NativeEndian, &back); err != nil || back != req {
		t.Fatalf("round trip = %+v, %v; want %+v", back, err, req)
	}

	spec := unix.DmTargetSpec{Sector_start: 9, Length: 1896, Status: 3, Next: 0x40}
	copy(spec.Target_type[:], "integrity")
	b.Reset()
	if err := binary.Write(&b, binary.NativeEndian, &spec); err != nil {
		t.Fatal(err)
	}
	raw = b.Bytes()
	if ne.Uint64(raw[0:]) != 9 || ne.Uint64(raw[8:]) != 1896 || ne.Uint32(raw[16:]) != 3 || ne.Uint32(raw[20:]) != 0x40 ||
		string(raw[24:33]) != "integrity" {
		t.Fatalf("dm_target_spec fields not at their C offsets: % x", raw)
	}
}

func TestControlIoctlRefusesAShortRequest(t *testing.T) {
	if err := controlIoctl(unix.DM_TABLE_LOAD, "DM_TABLE_LOAD", make([]byte, 8)); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("controlIoctl with a short buffer = %v, want ErrInvalidArgument", err)
	}
}

func TestDevRequestAddressesTheDeviceByNumberAlone(t *testing.T) {
	const devNo = 0xfd03
	targets := []CryptTarget{
		{Start: 0, Length: 4096, BackendDevice: "8:16", BackendOffset: 16 << 20, Cipher: "aes-xts-plain64",
			KeyID: ":64:logon:cryptsetup:u-new", IVOffset: 0, SectorSize: 4096, Flags: []string{"allow_discards"}},
		{Start: 4096, Length: 8192, BackendDevice: "8:16", BackendOffset: 16<<20 + 4096, Cipher: "aes-xts-plain64",
			KeyID: ":64:logon:cryptsetup:u-old", IVOffset: 8, SectorSize: 512},
	}
	buf, err := devRequest(devNo, 0, 0, targets)
	if err != nil {
		t.Fatalf("devRequest = %v", err)
	}
	var req unix.DmIoctl
	if err := binary.Read(bytes.NewReader(buf), binary.NativeEndian, &req); err != nil {
		t.Fatal(err)
	}
	if req.Dev != devNo || req.Name != [128]byte{} || req.Uuid != [129]byte{} {
		t.Fatalf("request dev %#x name %q uuid %q, want dev %#x and no name or UUID", req.Dev, req.Name[:8], req.Uuid[:8], uint64(devNo))
	}
	if req.Target_count != 2 || int(req.Data_size) != len(buf) || req.Data_start != unix.SizeofDmIoctl {
		t.Fatalf("request counts %d targets in %d bytes (start %d), buffer %d", req.Target_count, req.Data_size, req.Data_start, len(buf))
	}
	want := []string{
		"aes-xts-plain64 :64:logon:cryptsetup:u-new 0 8:16 32768 2 allow_discards sector_size:4096",
		"aes-xts-plain64 :64:logon:cryptsetup:u-old 8 8:16 32776 0",
	}
	off := unix.SizeofDmIoctl
	for i, w := range want {
		var spec unix.DmTargetSpec
		if err := binary.Read(bytes.NewReader(buf[off:]), binary.NativeEndian, &spec); err != nil {
			t.Fatal(err)
		}
		params := buf[off+unix.SizeofDmTargetSpec : off+int(spec.Next)]
		got := string(params[:bytes.IndexByte(params, 0)])
		typ := string(spec.Target_type[:bytes.IndexByte(spec.Target_type[:], 0)])
		if typ != "crypt" || got != w || spec.Sector_start != targets[i].Start/512 || spec.Length != targets[i].Length/512 || spec.Next%8 != 0 {
			t.Fatalf("target %d = %s %q at %d+%d next %d, want crypt %q", i, typ, got, spec.Sector_start, spec.Length, spec.Next, w)
		}
		off += int(spec.Next)
	}
	if off != len(buf) {
		t.Fatalf("targets end at %d, buffer is %d bytes", off, len(buf))
	}

	resume, err := devRequest(devNo, 0, udevPrimarySource, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := binary.Read(bytes.NewReader(resume), binary.NativeEndian, &req); err != nil {
		t.Fatal(err)
	}
	if req.Dev != devNo || req.Event_nr != udevPrimarySource || req.Target_count != 0 || len(resume) != unix.SizeofDmIoctl {
		t.Fatalf("resume request dev %#x event %#x targets %d len %d", req.Dev, req.Event_nr, req.Target_count, len(resume))
	}
}

func TestDevRequestRefusesKeyBytesAndANumberlessDevice(t *testing.T) {
	good := CryptTarget{Length: 512, BackendDevice: "8:16", Cipher: "aes-xts-plain64", KeyID: ":64:logon:k"}
	if _, err := devRequest(0, 0, 0, nil); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("devRequest without a device number = %v, want ErrInvalidArgument", err)
	}
	bad := good
	bad.KeyID = "00112233445566778899aabbccddeeff"
	if _, err := devRequest(1, 0, 0, []CryptTarget{bad}); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("devRequest with a hex key = %v, want ErrInvalidArgument", err)
	}
	bad = good
	bad.Length = 100
	if _, err := devRequest(1, 0, 0, []CryptTarget{bad}); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("devRequest with a partial sector = %v, want ErrInvalidArgument", err)
	}
	if err := LoadCryptTable(1); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("LoadCryptTable with no target = %v, want ErrInvalidArgument", err)
	}
	if err := SuspendDevice(0); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("SuspendDevice(0) = %v, want ErrInvalidArgument", err)
	}
	if err := ResumeDevice(0); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("ResumeDevice(0) = %v, want ErrInvalidArgument", err)
	}
}

// TestCryptTargetRefusesAFieldTheKernelWouldSplit: an empty field or one with
// white space never reaches the ioctl, whichever field it is.
func TestCryptTargetRefusesAFieldTheKernelWouldSplit(t *testing.T) {
	good := CryptTarget{Length: 512, BackendDevice: "8:16", Cipher: "aes-xts-plain64", KeyID: ":64:logon:k", Flags: []string{"allow_discards"}}
	if _, err := good.Spec(); err != nil {
		t.Fatalf("Spec of a good target = %v", err)
	}
	fields := map[string]func(c *CryptTarget, v string){
		"cipher": func(c *CryptTarget, v string) { c.Cipher = v },
		"key":    func(c *CryptTarget, v string) { c.KeyID = v },
		"device": func(c *CryptTarget, v string) { c.BackendDevice = v },
		"flag":   func(c *CryptTarget, v string) { c.Flags = []string{v} },
	}
	for field, set := range fields {
		for _, v := range []string{"", ":a b", " :a", ":a ", ":a\tb", ":a\nb", ":a\vb", ":a\fb", ":a\rb", ":a\xa0b"} {
			bad := good
			set(&bad, v)
			if spec, err := bad.Spec(); !errors.Is(err, errs.ErrInvalidArgument) || spec != "" {
				t.Errorf("Spec with %s %q = %q, %v, want ErrInvalidArgument", field, v, spec, err)
			}
			if _, err := devRequest(1, 0, 0, []CryptTarget{bad}); !errors.Is(err, errs.ErrInvalidArgument) {
				t.Errorf("devRequest with %s %q = %v, want ErrInvalidArgument", field, v, err)
			}
		}
	}
}
