// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package dmcrypt

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	dmpkg "github.com/jeremyhahn/go-luks2/internal/dm"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/integrity"
)

// formatSteps installs the fake device mapper and records, in order, every
// step formatIntegrityTarget takes: the superblock zeroing, each create,
// integrity table load and remove, and the wipe.
type formatSteps struct {
	fake        *fakeDeviceMapper
	steps       []string
	tables      []dmpkg.IntegrityTable
	zeroErr     error
	wipeErr     error
	wipedPath   string
	cancelOnRun context.CancelFunc
}

func installFormatSteps(t *testing.T) *formatSteps {
	t.Helper()
	s := &formatSteps{fake: newFakeDeviceMapper()}
	s.fake.superblock = testIntegritySuperblock()
	s.fake.install(t)
	(&fakeKeyring{}).install(t)
	recordRetryWaits(t)

	create, loadIntegrity, remove := sys.create, sys.loadIntegrity, sys.remove
	sys.create = func(ctx context.Context, name, uuid string) (uint64, error) {
		s.steps = append(s.steps, "create "+name)
		return create(ctx, name, uuid)
	}
	sys.loadIntegrity = func(name string, table dmpkg.IntegrityTable) error {
		s.steps = append(s.steps, "integrity table "+name)
		s.tables = append(s.tables, table)
		return loadIntegrity(name, table)
	}
	sys.remove = func(name string) error {
		s.steps = append(s.steps, "remove "+name)
		return remove(name)
	}
	sys.zeroIntegritySuperblock = func(string, uint64, uint64) error {
		s.steps = append(s.steps, "zero superblock")
		return s.zeroErr
	}
	sys.wipeDevice = func(ctx context.Context, path string) error {
		s.steps = append(s.steps, "wipe")
		s.wipedPath = path
		if s.cancelOnRun != nil {
			s.cancelOnRun()
			return ctx.Err()
		}
		return s.wipeErr
	}
	return s
}

func TestFormatIntegrityTargetFormatsThenWipesThenTearsDown(t *testing.T) {
	s := installFormatSteps(t)
	if err := formatIntegrityTarget(context.Background(), "/dev/vol", "0011", integrityTestTarget(), testKey(t, make([]byte, 64))); err != nil {
		t.Fatalf("formatIntegrityTarget = %v", err)
	}
	// The temporary name is the pid plus a random part; take it from the
	// first create step and check its shape.
	tmp := "temporary-luks2-" + strconv.Itoa(os.Getpid()) + "-"
	if len(s.steps) > 1 {
		if dif, ok := strings.CutPrefix(s.steps[1], "create "); ok && strings.HasPrefix(dif, tmp) && len(dif) == len(tmp)+8+len("_dif") {
			tmp = strings.TrimSuffix(dif, "_dif")
		}
	}
	want := []string{
		"zero superblock",
		"create " + tmp + "_dif", "integrity table " + tmp + "_dif", "remove " + tmp + "_dif",
		"create " + tmp + "_dif", "integrity table " + tmp + "_dif", "create " + tmp,
		"wipe",
		"remove " + tmp, "remove " + tmp + "_dif",
	}
	if !slices.Equal(s.steps, want) {
		t.Fatalf("steps\n got %q\nwant %q", s.steps, want)
	}
	if live := s.fake.live(); len(live) != 0 {
		t.Fatalf("mappings left live: %v", live)
	}
	if !strings.HasSuffix(s.wipedPath, "/"+tmp) {
		t.Errorf("wiped %q, want the temporary crypt mapping", s.wipedPath)
	}
	format := s.tables[0]
	if format.Length != integrityFormatSectors || !format.FixPadding || format.TagBytes != 32 || format.BackendOffset != 32768 {
		t.Errorf("superblock format table %+v, want 8 sectors with fix_padding over the segment", format)
	}
	if s.tables[1].Length != 1896 {
		t.Errorf("stacked table length %d, want the superblock's provided data sectors", s.tables[1].Length)
	}
}

func TestFormatIntegrityTargetLeavesNothingOnFailure(t *testing.T) {
	boom := errors.New("boom")
	cases := map[string]struct {
		apply     func(*formatSteps)
		wantSteps int // steps taken, teardown included
	}{
		"zero":          {func(s *formatSteps) { s.zeroErr = boom }, 1},
		"format load":   {func(s *formatSteps) { s.fake.integrityLoadErr = unix.EINVAL }, 0},
		"superblock":    {func(s *formatSteps) { s.fake.superblockErr = boom }, 4},
		"crypt load":    {func(s *formatSteps) { s.fake.loadErr = unix.EINVAL }, 0},
		"wipe":          {func(s *formatSteps) { s.wipeErr = boom }, 10},
		"wipe canceled": {nil, 10},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := installFormatSteps(t)
			ctx := context.Background()
			if tc.apply != nil {
				tc.apply(s)
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
				s.cancelOnRun = cancel
			}
			err := formatIntegrityTarget(ctx, "/dev/vol", "0011", integrityTestTarget(), testKey(t, make([]byte, 64)))
			if err == nil {
				t.Fatal("formatIntegrityTarget reported success")
			}
			if errors.Is(err, ErrStillLive) {
				t.Fatalf("the teardown did not confirm the removal: %v", err)
			}
			if live := s.fake.live(); len(live) != 0 {
				t.Fatalf("mappings left live after the failure: %v (steps %q)", live, s.steps)
			}
			if tc.wantSteps > 0 && len(s.steps) != tc.wantSteps {
				t.Errorf("steps %q, want %d of them", s.steps, tc.wantSteps)
			}
			if tc.apply == nil && !errors.Is(err, context.Canceled) {
				t.Errorf("err = %v, want context.Canceled", err)
			}
			if name == "wipe" && (!errors.Is(err, errs.ErrIO) || !errors.Is(err, boom)) {
				t.Errorf("err = %v, want ErrIO with the wipe's own error as its cause", err)
			}
		})
	}
}

func TestFormatIntegrityTargetRefusesAPlainSegment(t *testing.T) {
	s := installFormatSteps(t)
	target := integrityTestTarget()
	target.Integrity = nil
	err := formatIntegrityTarget(context.Background(), "/dev/vol", "0011", target, testKey(t, make([]byte, 64)))
	if !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("formatIntegrityTarget on a plain segment = %v, want ErrInvalidArgument", err)
	}
	if len(s.steps) != 0 {
		t.Fatalf("steps taken: %q", s.steps)
	}
}

// cachedSuperblockDevice models the superblock sector of a block device and
// the host page cache over it: a buffered write leaves its page cached, the
// kernel's dm-integrity writes go under the cache, and a buffered read
// returns the cached page when there is one.
type cachedSuperblockDevice struct {
	disk  []byte
	cache []byte // nil: not cached
}

// installCachedSuperblockDevice routes the format steps' superblock I/O
// through d; kernelWrites says whether the format table's load writes a
// superblock (a device that refuses the format writes none).
func installCachedSuperblockDevice(t *testing.T, kernelWrites bool) {
	t.Helper()
	d := &cachedSuperblockDevice{disk: make([]byte, dmpkg.IntegritySuperblockSize)}
	zero, load := sys.zeroIntegritySuperblock, sys.loadIntegrity
	sys.zeroIntegritySuperblock = func(path string, devNo, offset uint64) error {
		d.disk = make([]byte, dmpkg.IntegritySuperblockSize)
		d.cache = slices.Clone(d.disk)
		return zero(path, devNo, offset)
	}
	sys.loadIntegrity = func(name string, table dmpkg.IntegrityTable) error {
		if kernelWrites && table.Length == integrityFormatSectors {
			d.disk = testIntegritySuperblock()
		}
		return load(name, table)
	}
	sys.readIntegritySuperblock = func(string, uint64, uint64) ([]byte, error) {
		if d.cache == nil {
			d.cache = slices.Clone(d.disk)
		}
		return slices.Clone(d.cache), nil
	}
	sys.dropCachedSuperblock = func(string, uint64, uint64) error {
		d.cache = nil
		return nil
	}
}

// TestFormatIntegrityTargetReadsTheSuperblockPastThePageCache is the queue's
// integration failure ("no \"integrt\" magic at the segment offset"): the
// zeros Format wrote stay in the page cache while the kernel writes the
// superblock under it, so Format must evict the cache before it reads.
func TestFormatIntegrityTargetReadsTheSuperblockPastThePageCache(t *testing.T) {
	s := installFormatSteps(t)
	installCachedSuperblockDevice(t, true)
	if err := formatIntegrityTarget(context.Background(), "/dev/vol", "0011", integrityTestTarget(), testKey(t, make([]byte, 64))); err != nil {
		t.Fatalf("formatIntegrityTarget over a cached superblock = %v", err)
	}
	if len(s.tables) != 2 || s.tables[1].Length != 1896 {
		t.Fatalf("tables %+v, want the stacked table sized by the superblock the kernel wrote", s.tables)
	}
	if live := s.fake.live(); len(live) != 0 {
		t.Fatalf("mappings left live: %v", live)
	}
}

// TestFormatIntegrityTargetRefusesADeviceWithNoSuperblock: evicting the
// cache does not weaken the check; a device that really holds no superblock
// after the format table loads is refused and nothing is left mapped.
func TestFormatIntegrityTargetRefusesADeviceWithNoSuperblock(t *testing.T) {
	s := installFormatSteps(t)
	installCachedSuperblockDevice(t, false)
	err := formatIntegrityTarget(context.Background(), "/dev/vol", "0011", integrityTestTarget(), testKey(t, make([]byte, 64)))
	if !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("formatIntegrityTarget with no superblock written = %v, want ErrInvalidHeader", err)
	}
	if live := s.fake.live(); len(live) != 0 {
		t.Fatalf("mappings left live: %v", live)
	}
}

func TestDataFormatterIsRegistered(t *testing.T) {
	if !integrity.HasDataFormatter() {
		t.Fatal("pkg/dmcrypt registers no integrity data formatter")
	}
	if err := formatIntegrityDataHook(context.Background(), nil, nil); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("the hook with no volume = %v, want ErrInvalidArgument", err)
	}
}

func TestWipeDeviceZeroesEveryByteAndHonoursCtx(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dev")
	size := 2*wipeChunk + 4096
	if err := os.WriteFile(path, bytes.Repeat([]byte{0xa5}, size), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := wipeDevice(context.Background(), path); err != nil {
		t.Fatalf("wipeDevice = %v", err)
	}
	got, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != size || !bytes.Equal(got, make([]byte, size)) {
		t.Fatal("wipeDevice left non-zero bytes or changed the size")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := wipeDevice(ctx, path); !errors.Is(err, context.Canceled) {
		t.Fatalf("wipeDevice with a canceled ctx = %v, want context.Canceled", err)
	}
}

// wipeCancelAfter is a context whose Err reports context.Canceled from its
// (n+1)th call on, so wipeDevice, which checks ctx once per chunk, is
// canceled after exactly n chunks.
type wipeCancelAfter struct {
	context.Context
	n, calls int
}

func (c *wipeCancelAfter) Err() error {
	c.calls++
	if c.calls > c.n {
		return context.Canceled
	}
	return nil
}

// TestWipeDeviceStopsAtTheChunkBoundaryOnCancellation: a cancellation
// observed after the first chunk leaves that chunk zeroed and every later
// one untouched.
func TestWipeDeviceStopsAtTheChunkBoundaryOnCancellation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dev")
	size := 2*wipeChunk + 4096
	if err := os.WriteFile(path, bytes.Repeat([]byte{0xa5}, size), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := &wipeCancelAfter{Context: context.Background(), n: 1}
	if err := wipeDevice(ctx, path); !errors.Is(err, context.Canceled) {
		t.Fatalf("wipeDevice canceled after one chunk = %v, want context.Canceled", err)
	}
	got, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:wipeChunk], make([]byte, wipeChunk)) {
		t.Error("the first chunk is not zero")
	}
	if !bytes.Equal(got[wipeChunk:], bytes.Repeat([]byte{0xa5}, size-wipeChunk)) {
		t.Error("wipeDevice wrote past the chunk at which it was canceled")
	}
}

// TestWipeDeviceReportsAWriteFailure: a device that opens for writing but
// refuses the write fails the wipe. A memfd sealed against writes is that
// device: the open succeeds, every write returns EPERM.
func TestWipeDeviceReportsAWriteFailure(t *testing.T) {
	fd, err := unix.MemfdCreate("wipe-sealed", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatalf("memfd_create: %v", err)
	}
	memfd := os.NewFile(uintptr(fd), "wipe-sealed")
	defer func() { _ = memfd.Close() }()
	if err := memfd.Truncate(2 * wipeChunk); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.FcntlInt(memfd.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW); err != nil {
		t.Fatalf("F_ADD_SEALS: %v", err)
	}

	path := "/proc/self/fd/" + strconv.Itoa(int(memfd.Fd())) // #nosec G115 -- a descriptor number fits an int
	probe, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("precondition: the sealed memfd does not open for writing: %v", err)
	}
	_ = probe.Close()

	if err := wipeDevice(context.Background(), path); err == nil {
		t.Fatal("wipeDevice on a device that refuses writes succeeded")
	}
}

// TestWipeDeviceReportsASyncFailure: every write succeeds but the final
// sync fails; the wipe must fail rather than claim the zeros are durable.
// /dev/null takes the writes and refuses fsync with EINVAL.
func TestWipeDeviceReportsASyncFailure(t *testing.T) {
	probe, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := probe.Sync(); err == nil {
		t.Fatalf("precondition: Sync on %s succeeded, want it to fail", os.DevNull)
	}
	_ = probe.Close()

	if err := wipeDevice(context.Background(), os.DevNull); err == nil {
		t.Fatal("wipeDevice whose sync fails succeeded")
	}
}

func TestZeroIntegritySuperblockRefusesANonBlockDevice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dev")
	if err := os.WriteFile(path, make([]byte, 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := zeroIntegritySuperblock(path, 0, 0); !errors.Is(err, ErrDeviceChanged) {
		t.Fatalf("zeroIntegritySuperblock on a regular file = %v, want ErrDeviceChanged", err)
	}
}

func TestDropCachedSuperblockRefusesANonBlockDevice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dev")
	if err := os.WriteFile(path, make([]byte, 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := dropCachedSuperblock(path, 0, 0); !errors.Is(err, ErrDeviceChanged) {
		t.Fatalf("dropCachedSuperblock on a regular file = %v, want ErrDeviceChanged", err)
	}
	if err := dropCachedSuperblock(filepath.Join(t.TempDir(), "missing"), 0, 0); err == nil {
		t.Fatal("dropCachedSuperblock on a missing path succeeded")
	}
}
