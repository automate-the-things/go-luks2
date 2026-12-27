// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package dmcrypt_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/internal/reencryptlive"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/jeremyhahn/go-luks2/test/internal/harness"
)

// The crash test re-executes this test binary as the rotating process; these
// variables tell the child its role, the loop device and the mapping.
const (
	onlineChildRoleEnv    = "GO_LUKS2_ITEST_ONLINE_ROLE"
	onlineChildDeviceEnv  = "GO_LUKS2_ITEST_ONLINE_DEVICE"
	onlineChildMappingEnv = "GO_LUKS2_ITEST_ONLINE_MAPPING"
	onlineChildRoleRotate = "rotate"
)

func init() {
	if role := os.Getenv(onlineChildRoleEnv); role != "" {
		os.Exit(runOnlineChild(role, os.Getenv(onlineChildDeviceEnv), os.Getenv(onlineChildMappingEnv)))
	}
}

// runOnlineChild rotates the volume on device online over mapping, printing
// one line per committed hot zone so the parent can kill it mid-run.
func runOnlineChild(role, device, mapping string) int {
	if role != onlineChildRoleRotate {
		fmt.Fprintf(os.Stderr, "unknown role %q\n", role)
		return 2
	}
	ctx := context.Background()
	v, err := luks2.Open(ctx, device)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Open: %v\n", err)
		return 1
	}
	defer func() { _ = v.Close() }()
	pass, err := enclave.NewMemoryCopy([]byte(canonicalPassphrase))
	if err != nil {
		fmt.Fprintf(os.Stderr, "passphrase: %v\n", err)
		return 1
	}
	defer func() { _ = pass.Destroy() }()
	key, err := v.Unlock(ctx, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Unlock: %v\n", err)
		return 1
	}
	defer key.Destroy()
	nk, err := v.Reencrypt(reencryptlive.WithMapping(ctx, mapping), key, luks2.ReencryptParams{
		Resilience: luks2.ReencryptResilienceJournal,
		Keyslots:   []luks2.ReencryptKeyslot{{Slot: 0, Pass: pass}},
		Progress:   func(p luks2.ReencryptProgress) { fmt.Printf("zone %d %d\n", p.Done, p.Total) },
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Reencrypt: %v\n", err)
		return 1
	}
	nk.Destroy()
	return 0
}

// activateLibrary opens the volume on device, unlocks it with the canonical
// passphrase, maps it as name through dmcrypt.Activate and closes the volume.
func activateLibrary(t *testing.T, device, name string) {
	t.Helper()
	ctx := context.Background()
	v, err := luks2.Open(ctx, device)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = v.Close() }()
	pass, err := enclave.NewMemoryCopy([]byte(canonicalPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pass.Destroy() }()
	key, err := v.Unlock(ctx, pass)
	if err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	defer key.Destroy()
	if err := activateRecorded(v, key, name); err != nil {
		t.Fatalf("Activate failed: %v", err)
	}
}

// fileWriter writes files into dir, each fsynced before its hash is kept,
// until stopped.
// writerFiles bounds the load: the writer cycles over this many names, so
// it rewrites a fixed set of files (writerFiles x 32 KiB) instead of filling
// the filesystem while the rotation runs.
const writerFiles = 64

// fileWriter writes 32 KiB files of random data under dir, each named
// prefix plus a number, and records the hash of every file whose data and
// directory entry are durable (file and directory fsynced).
type fileWriter struct {
	dir    string
	prefix string
	mu     sync.Mutex
	hashes map[string][sha256.Size]byte
	writes int
	err    error
	stop   chan struct{}
	done   chan struct{}
	once   sync.Once
}

// startFileWriter starts a writer and registers a cleanup that stops it. The
// writer starts after the mount, so its cleanup runs before the unmount
// cleanup of newOnlineVolume: no writer holds the filesystem busy.
func startFileWriter(t *testing.T, dir, prefix string) *fileWriter {
	t.Helper()
	w := &fileWriter{dir: dir, prefix: prefix, hashes: map[string][sha256.Size]byte{}, stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(w.done)
		for i := 0; ; i++ {
			select {
			case <-w.stop:
				return
			default:
			}
			if err := w.writeOne(fmt.Sprintf("%s%05d", w.prefix, i%writerFiles)); err != nil {
				w.mu.Lock()
				w.err = err
				w.mu.Unlock()
				return
			}
		}
	}()
	t.Cleanup(func() {
		w.halt()
		select {
		case <-w.done:
		case <-time.After(2 * time.Minute):
			t.Error("the file writer did not stop at cleanup: I/O on the mapping is stuck")
		}
	})
	return w
}

func (w *fileWriter) halt() { w.once.Do(func() { close(w.stop) }) }

func (w *fileWriter) writeOne(name string) error {
	buf := make([]byte, 32<<10)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	f, err := os.Create(filepath.Join(w.dir, name)) // #nosec G304 -- under the test's mount point
	if err != nil {
		return err
	}
	if _, err := f.Write(buf); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	d, err := os.Open(w.dir) // #nosec G304 -- the test's mount point
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	if err := d.Close(); err != nil {
		return err
	}
	w.mu.Lock()
	w.hashes[name] = sha256.Sum256(buf)
	w.writes++
	w.mu.Unlock()
	return nil
}

// count returns the number of durable writes so far (a rewrite counts again).
func (w *fileWriter) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writes
}

// waitFor waits until n durable writes are done, or fails when the writer
// stopped first (finish reports its error).
func (w *fileWriter) waitFor(t *testing.T, n int) {
	t.Helper()
	for w.count() < n {
		select {
		case <-w.done:
			w.finish(t)
			t.Fatalf("the file writer stopped after %d of %d writes", w.count(), n)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (w *fileWriter) finish(t *testing.T) map[string][sha256.Size]byte {
	t.Helper()
	w.halt()
	select {
	case <-w.done:
	case <-time.After(2 * time.Minute):
		t.Fatal("the file writer did not stop: I/O on the mapping is stuck")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		t.Fatalf("writing through the mapping failed: %v", w.err)
	}
	out := make(map[string][sha256.Size]byte, len(w.hashes))
	for k, v := range w.hashes {
		out[k] = v
	}
	return out
}

// checkFiles checks every file in hashes under dir has its sha256.
func checkFiles(t *testing.T, dir string, hashes map[string][sha256.Size]byte) {
	t.Helper()
	if len(hashes) == 0 {
		t.Fatal("no file was written")
	}
	for name, want := range hashes {
		got, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- under the test's mount point
		if err != nil {
			t.Fatalf("reading %s: %v", name, err)
		}
		if sha256.Sum256(got) != want {
			t.Fatalf("%s does not hold what was written", name)
		}
	}
}

// mountMapping mounts the ext4 at the dm node path on dir.
func mountMapping(t *testing.T, path, dir string) {
	t.Helper()
	if err := unix.Mount(path, dir, "ext4", 0, ""); err != nil {
		t.Fatalf("mounting %s: %v", path, err)
	}
}

func unmount(t *testing.T, dir string) {
	t.Helper()
	if err := unix.Unmount(dir, 0); err != nil {
		t.Fatalf("unmounting %s: %v", dir, err)
	}
}

// verifyUnderNewKey maps the rotated volume afresh from its header and the
// passphrase through cryptsetup, checks the filesystem and every file.
func verifyUnderNewKey(t *testing.T, loopDev string, hashes map[string][sha256.Size]byte) {
	t.Helper()
	name := runVolume(t, "online-verify")
	// cryptsetup creates this mapping, so it is recorded in the run ledger
	// before the open: a run killed while it is mapped leaves it to the reaper.
	if err := runSuite.Ledger.ActivateRecordedAhead(runSuite.Remover, loopDev, name, func() error {
		cmd := exec.Command("cryptsetup", "open", "--type", "luks2", "--key-file", "-", loopDev, name) // #nosec G204 -- test device and run-scoped name
		cmd.Stdin = strings.NewReader(canonicalPassphrase)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("cryptsetup open: %w\n%s", err, out)
		}
		return nil
	}); err != nil {
		t.Fatalf("mapping the rotated volume through cryptsetup: %v", err)
	}
	defer releaseVolume(t, name)
	path := "/dev/mapper/" + name
	if err := harness.CheckFilesystem(path, harness.FilesystemExt4, false); err != nil {
		t.Fatalf("fsck after the rotation: %v", err)
	}
	dir := t.TempDir()
	mountMapping(t, path, dir)
	defer unmount(t, dir)
	checkFiles(t, dir, hashes)
}

// newOnlineVolume formats a volume on a loop device, maps it, makes ext4
// and mounts it; it returns the loop device, mapping name and mount point.
func newOnlineVolume(t *testing.T, base string) (string, string, string) {
	t.Helper()
	loopDev := libraryVolumeLoop(t, base+".img")
	name := runVolume(t, base)
	activateLibrary(t, loopDev, name)
	t.Cleanup(func() { releaseVolume(t, name) })
	if err := harness.MakeFilesystem(name, "ext4", "online"); err != nil {
		t.Fatalf("mkfs: %v", err)
	}
	dir := t.TempDir()
	if err := harness.Mount(harness.MountOptions{Device: name, MountPoint: dir, FSType: "ext4"}); err != nil {
		t.Fatalf("mount: %v", err)
	}
	// Registered after releaseVolume, so it runs first (cleanups are LIFO):
	// on a failure path the filesystem is unmounted before the mapping is
	// deactivated and before the TempDir is removed. On the success path
	// closeOnline has already unmounted it, and EINVAL means "not mounted".
	t.Cleanup(func() { unmountAtCleanup(t, dir) })
	return loopDev, name, dir
}

// unmountAtCleanup unmounts dir if it is still mounted, retrying while it is
// busy and detaching it lazily as a last resort, so the mapping under it can
// be deactivated.
func unmountAtCleanup(t *testing.T, dir string) {
	t.Helper()
	var err error
	for range 50 {
		err = unix.Unmount(dir, 0)
		if err == nil || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT) {
			return
		}
		if !errors.Is(err, unix.EBUSY) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if derr := unix.Unmount(dir, unix.MNT_DETACH); derr != nil && !errors.Is(derr, unix.EINVAL) {
		t.Errorf("unmounting %s at cleanup: %v (lazy detach: %v)", dir, err, derr)
	}
}

// closeOnline unmounts dir, checks the filesystem through the mapping and
// releases it.
func closeOnline(t *testing.T, name, dir string) {
	t.Helper()
	if err := harness.Unmount(dir, 0); err != nil {
		t.Fatalf("unmount: %v", err)
	}
	path, err := mappedPath(t, name)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if err := harness.CheckFilesystem(path, harness.FilesystemExt4, false); err != nil {
		t.Fatalf("fsck through the rotated mapping: %v", err)
	}
	releaseVolume(t, name)
}

// TestOnlineReencryptUnderLoad rotates the key of a mounted volume while a
// writer keeps writing and fsyncing files through it; afterwards the
// filesystem is clean and every file holds what was written, read through a
// fresh mapping under the new key.
func TestOnlineReencryptUnderLoad(t *testing.T) {
	requireRoot(t)
	requireCryptsetupDeclared(t)
	loopDev, name, dir := newOnlineVolume(t, "online")

	w := startFileWriter(t, dir, "f")
	v, key := openAndUnlock(t, loopDev, []byte(canonicalPassphrase))
	pass, err := enclave.NewMemoryCopy([]byte(canonicalPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pass.Destroy() }()
	// At the first zone boundary before the last, the run waits (bounded)
	// for a durable write through the live mapping: the test fails unless
	// the writer makes progress between zones, not only before or after.
	var synced bool
	var syncErr error
	nk, err := v.Reencrypt(reencryptlive.WithMapping(context.Background(), name), key, luks2.ReencryptParams{
		Resilience: luks2.ReencryptResilienceJournal,
		Keyslots:   []luks2.ReencryptKeyslot{{Slot: 0, Pass: pass}},
		Progress: func(p luks2.ReencryptProgress) {
			if synced || syncErr != nil || p.Done >= p.Total {
				return
			}
			n := w.count()
			deadline := time.After(2 * time.Minute)
			for w.count() <= n {
				select {
				case <-w.done:
					syncErr = fmt.Errorf("the file writer stopped after %d writes", w.count())
					return
				case <-deadline:
					syncErr = errors.New("no durable write completed between zones within 2 minutes")
					return
				case <-time.After(10 * time.Millisecond):
				}
			}
			synced = true
		},
	})
	if err != nil {
		w.finish(t)
		t.Fatalf("online Reencrypt: %v", err)
	}
	nk.Destroy()
	_ = v.Close()
	hashes := w.finish(t)
	if syncErr != nil {
		t.Fatalf("write between zones: %v", syncErr)
	}
	if !synced {
		t.Fatal("the rotation reported no zone boundary before its last zone")
	}
	closeOnline(t, name, dir)
	verifyUnderNewKey(t, loopDev, hashes)
}

// TestOnlineReencryptCrashResume kills the rotating process mid-run, leaving
// the mapping as the crash left it (possibly suspended), then resumes the
// rotation online over the still-active mapping: no data is lost, and
// cryptsetup opens the volume under the new key.
func TestOnlineReencryptCrashResume(t *testing.T) {
	requireRoot(t)
	requireCryptsetupDeclared(t)
	loopDev, name, dir := newOnlineVolume(t, "online-crash")

	w := startFileWriter(t, dir, "f")
	w.waitFor(t, 16)
	before := w.finish(t)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0]) // #nosec G204 -- this test binary, re-executed
	cmd.Env = append(os.Environ(), onlineChildRoleEnv+"="+onlineChildRoleRotate,
		onlineChildDeviceEnv+"="+loopDev, onlineChildMappingEnv+"="+name)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting the rotating child: %v", err)
	}
	zones := make(chan string, 64)
	go func() {
		defer close(zones)
		s := bufio.NewScanner(stdout)
		for s.Scan() {
			zones <- s.Text()
		}
	}()
	line, ok := <-zones
	if !ok {
		_ = cmd.Wait()
		t.Fatalf("the child committed no hot zone:\n%s", stderr.String())
	}
	var done, total uint64
	if _, err := fmt.Sscanf(line, "zone %d %d", &done, &total); err != nil || done >= total {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("the child finished before it could be killed (%q):\n%s", line, stderr.String())
	}
	if err := cmd.Process.Signal(unix.SIGKILL); err != nil {
		t.Fatalf("killing the child: %v", err)
	}
	for range zones {
	}
	_ = cmd.Wait()

	_, metadata, err := harness.ReadCurrentHeader(loopDev)
	if err != nil {
		t.Fatalf("ReadCurrentHeader after the kill: %v", err)
	}
	if len(metadata.Segments) < 2 {
		t.Fatalf("the killed rotation left %d segment(s); it was not mid-run", len(metadata.Segments))
	}

	pass, err := enclave.NewMemoryCopy([]byte(canonicalPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pass.Destroy() }()
	v, err := luks2.Open(context.Background(), loopDev)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	nk, err := v.ResumeReencrypt(reencryptlive.WithMapping(context.Background(), name), pass, luks2.ReencryptParams{})
	if err != nil {
		_ = v.Close()
		t.Fatalf("online ResumeReencrypt over the active mapping: %v", err)
	}
	nk.Destroy()
	_ = v.Close()

	// The resumed mapping serves I/O again under the new key. The second
	// writer uses its own names: reusing f00000.. would overwrite the files
	// written (and fsynced) before the kill, which are checked below.
	after := startFileWriter(t, dir, "post-f")
	after.waitFor(t, 4)
	for k, h := range after.finish(t) {
		before[k] = h
	}
	checkFiles(t, dir, before)
	closeOnline(t, name, dir)
	verifyUnderNewKey(t, loopDev, before)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal("the child ran into its timeout")
	}
}
