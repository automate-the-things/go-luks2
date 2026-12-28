// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package dmcrypt_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/internal/device"
	"github.com/jeremyhahn/go-luks2/internal/header"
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

// activateCryptsetup maps the volume on loopDev as name through cryptsetup.
func activateCryptsetup(t *testing.T, loopDev, name string) {
	t.Helper()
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
		t.Fatalf("mapping the volume through cryptsetup: %v", err)
	}
}

// verifyUnderNewKey maps the rotated volume afresh from its header and the
// passphrase through cryptsetup, checks the filesystem and every file.
func verifyUnderNewKey(t *testing.T, loopDev string, hashes map[string][sha256.Size]byte) {
	t.Helper()
	name := runVolume(t, "online-verify")
	activateCryptsetup(t, loopDev, name)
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
	return newOnlineVolumeBy(t, base, activateLibrary)
}

// newOnlineVolumeBy is newOnlineVolume with the mapping made by activate.
func newOnlineVolumeBy(t *testing.T, base string, activate func(t *testing.T, device, name string)) (string, string, string) {
	t.Helper()
	loopDev := libraryVolumeLoop(t, base+".img")
	name := runVolume(t, base)
	activate(t, loopDev, name)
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
	path, err := mappedPath(name)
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

// killRotatingChild starts this library's rotation of the volume mapped as
// name in another process and kills that after its first committed hot zone.
func killRotatingChild(t *testing.T, loopDev, name string) {
	t.Helper()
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
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal("the child ran into its timeout")
	}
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

	killRotatingChild(t, loopDev, name)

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
}

// rotationStop is the state of a rotation the test kills cryptsetup in. near
// is polled while cryptsetup runs and only has to be cheap; at decides, and is
// asked while cryptsetup is stopped and nothing can change the volume.
type rotationStop struct {
	near, at func(loopDev string) bool
}

// killCryptsetupRotation starts cryptsetup's online rotation of the volume
// mapped as name and kills it in the state stop describes. The state does not
// depend on when a signal lands: cryptsetup is stopped near it, the state is
// read while cryptsetup cannot run, and only then is it killed or let run on.
// It reports false when cryptsetup ended before it was stopped in that state.
// helpers are the mappings cryptsetup stacks under name; each is recorded in
// the run ledger as soon as it is seen.
func killCryptsetupRotation(t *testing.T, loopDev, name, resilience, hotzone string, stop rotationStop, helpers []string) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "cryptsetup", "reencrypt", "--batch-mode", "--active-name", name, // #nosec G204 -- test device and run-scoped name
		"--resilience", resilience, "--hotzone-size", hotzone, "--sector-size", "512",
		"--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "210000", loopDev)
	cmd.Stdin = strings.NewReader(canonicalPassphrase)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting cryptsetup reencrypt: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		_ = cmd.Wait()
	}()
	kill := func() {
		_ = cmd.Process.Kill()
		<-exited
	}
	defer kill()
	recorded := map[string]bool{}
	// pause waits a moment and reports whether cryptsetup is still there.
	pause := func() bool {
		recordHelpers(t, helpers, recorded, kill)
		select {
		case <-exited:
			if ctx.Err() != nil {
				t.Fatalf("cryptsetup ran into its timeout before it could be killed: %v\n%s", ctx.Err(), out.String())
			}
			t.Logf("cryptsetup ended before it was stopped in the wanted state:\n%s", out.String())
			return false
		case <-time.After(100 * time.Microsecond):
			return true
		}
	}
	for {
		if !stop.near(loopDev) {
			if !pause() {
				return false
			}
			continue
		}
		if err := cmd.Process.Signal(unix.SIGSTOP); err != nil {
			if !pause() {
				return false
			}
			continue
		}
		// The stop takes effect once the system call it landed in is done.
		for !processStopped(cmd.Process.Pid) {
			if !pause() {
				return false
			}
		}
		if stop.at(loopDev) {
			break
		}
		if err := cmd.Process.Signal(unix.SIGCONT); err != nil {
			t.Fatalf("continuing cryptsetup: %v", err)
		}
	}
	recordHelpers(t, helpers, recorded, kill)
	kill()
	if !stop.at(loopDev) {
		t.Fatalf("the killed cryptsetup left another state than the one it was stopped in\n%s", out.String())
	}
	return true
}

// processStopped reports whether a SIGSTOP took effect on the process pid.
func processStopped(pid int) bool {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	// The command name before the state is in parentheses and may hold any
	// character.
	fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	return len(fields) > 0 && fields[0] == "T"
}

// recordHelpers records each live mapping of names not in recorded yet,
// ending the run that makes them if that fails.
func recordHelpers(t *testing.T, names []string, recorded map[string]bool, kill func()) {
	t.Helper()
	for _, name := range names {
		if recorded[name] {
			continue
		}
		uuid, present, err := runSuite.Remover.MappingIdentity(name)
		if err == nil && present {
			err = runSuite.Ledger.Record(harness.KindMapping, name, uuid)
			recorded[name] = true
		}
		if err != nil {
			kill()
			t.Fatalf("recording the mapping %s: %v", name, err)
		}
	}
}

// rotationProgress returns what the header on loopDev records of a rotation;
// ok is false when it records none or cannot be read, as while its owner
// rewrites it.
func rotationProgress(loopDev string) (p header.ReencryptProgress, ok bool) {
	_, m, err := harness.ReadCurrentHeader(loopDev)
	if err != nil {
		return p, false
	}
	st, in, err := m.ReencryptState()
	if err != nil || !in {
		return p, false
	}
	p, err = st.Progress(m)
	return p, err == nil
}

// rotationMidRun reports whether the header on loopDev records a rotation
// with some data rewritten and some not.
func rotationMidRun(loopDev string) bool {
	p, ok := rotationProgress(loopDev)
	return ok && p.Done.Length > 0 && !p.Complete
}

// rotationBetweenZones is rotationMidRun with no hot zone recorded.
func rotationBetweenZones(loopDev string) bool {
	p, ok := rotationProgress(loopDev)
	return ok && p.Done.Length > 0 && !p.Complete && !p.InHotzone
}

// rotationInZone reports whether the header on loopDev records a hot zone.
func rotationInZone(loopDev string) bool {
	p, ok := rotationProgress(loopDev)
	return ok && p.InHotzone
}

// hotZone is the checksum hot zone a header records: where it lies on the
// device, and where the checksums of its old ciphertext are.
type hotZone struct {
	offset, length int64
	checksums      int64
	block          int64
}

// readHotZone returns the checksum hot zone the header on loopDev records.
func readHotZone(loopDev string) (hotZone, error) {
	var z hotZone
	_, m, err := harness.ReadCurrentHeader(loopDev)
	if err != nil {
		return z, err
	}
	st, in, err := m.ReencryptState()
	if err != nil {
		return z, err
	}
	if !in || len(st.InReencryption) != 1 {
		return z, errors.New("the header records no single hot zone")
	}
	if st.Keyslot.Resilience != luks2.ReencryptResilienceChecksum || st.Keyslot.Hash != "sha256" || st.Keyslot.SectorSize == 0 {
		return z, fmt.Errorf("the hot zone is not under sha256 checksums: %+v", st.Keyslot)
	}
	z.block = int64(st.Keyslot.SectorSize)
	seg := m.Segments[st.InReencryption[0]]
	if z.offset, err = strconv.ParseInt(seg.Offset, 10, 64); err != nil {
		return z, err
	}
	if z.length, err = strconv.ParseInt(seg.Size, 10, 64); err != nil {
		return z, err
	}
	z.checksums, err = strconv.ParseInt(m.Keyslots[st.KeyslotID].Area.Offset, 10, 64)
	return z, err
}

// hotZoneStillOld reports whether the header on loopDev records a checksum hot
// zone of which nothing is rewritten: every block has its old checksum. It
// reads past the page cache, which device-mapper writes do not go through.
func hotZoneStillOld(loopDev string) bool {
	z, err := readHotZone(loopDev)
	if err != nil {
		return false
	}
	read := func(off, n int64) []byte {
		b, err := device.ReadPastCache(context.Background(), "read the hot zone", loopDev, off, int(n), os.OpenFile)
		if err != nil || int64(len(b)) != n {
			return nil
		}
		return b
	}
	data := read(z.offset, z.length)
	want := read(z.checksums, z.length/z.block*sha256.Size)
	if data == nil || want == nil {
		return false
	}
	for block := range slices.Chunk(data, int(z.block)) {
		sum := sha256.Sum256(block)
		if len(want) < len(sum) || !bytes.Equal(sum[:], want[:len(sum)]) {
			return false
		}
		want = want[len(sum):]
	}
	return true
}

// tearHotZone puts the first half of the still old hot zone on loopDev under
// the new key, as a crash in the middle of cryptsetup's write of it does. The
// new ciphertext is taken from a copy of the volume cryptsetup finishes.
func tearHotZone(t *testing.T, loopDev string) {
	t.Helper()
	z, err := readHotZone(loopDev)
	if err != nil {
		t.Fatalf("the hot zone to tear: %v", err)
	}
	half := z.length / 2
	if half == 0 || half%z.block != 0 {
		t.Fatalf("half of the hot zone, %d bytes, is not whole %d-byte checksum blocks", half, z.block)
	}
	dev, err := os.OpenFile(loopDev, os.O_RDWR, 0) // #nosec G304 -- the test's own loop device
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dev.Close() }()
	image := filepath.Join(t.TempDir(), "finished.img")
	finished, err := os.Create(image) // #nosec G304 -- under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(finished, dev)
	if err = errors.Join(err, finished.Close()); err != nil {
		t.Fatalf("copying the volume: %v", err)
	}
	copyDev := attachLoop(t, image)
	finishWithCryptsetup(t, copyDev)

	rewritten, err := device.ReadPastCache(t.Context(), "read the rewritten zone", copyDev, z.offset, int(half), os.OpenFile)
	if err != nil || int64(len(rewritten)) != half {
		t.Fatalf("reading the rewritten zone: %d bytes, %v", len(rewritten), err)
	}
	if _, err := dev.WriteAt(rewritten, z.offset); err != nil {
		t.Fatalf("tearing the hot zone: %v", err)
	}
	if err := dev.Sync(); err != nil {
		t.Fatal(err)
	}
	if hotZoneStillOld(loopDev) {
		t.Fatal("the torn hot zone still holds its old ciphertext; the test would measure nothing")
	}
}

// deviceSum hashes everything on loopDev: both header copies, the keyslots
// area and the data.
func deviceSum(t *testing.T, loopDev string) [sha256.Size]byte {
	t.Helper()
	f, err := os.Open(loopDev) // #nosec G304 -- the test's own loop device
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatalf("hashing %s: %v", loopDev, err)
	}
	return [sha256.Size]byte(h.Sum(nil))
}

// cutPower drops the mappings names, lowest first, and the filesystem on dir
// as a power loss would: every write not yet on the loop device fails, and
// the filesystem gets no clean unmount. names that do not exist are skipped.
func cutPower(t *testing.T, dir string, writer *fileWriter, names ...string) {
	t.Helper()
	present := func(name string) bool {
		_, ok, err := runSuite.Remover.MappingIdentity(name)
		if err != nil {
			t.Errorf("looking up the mapping %s: %v", name, err)
		}
		return ok
	}
	for _, name := range names {
		if !present(name) {
			continue
		}
		// A suspended mapping holds its writes back, and an unmount would
		// wait for them: the error table fails them instead.
		if out, err := exec.Command("dmsetup", "wipe_table", "--force", "--noflush", "--nolockfs", name).CombinedOutput(); err != nil { // #nosec G204 -- run-scoped name
			t.Errorf("dmsetup wipe_table %s: %v\n%s", name, err, out)
		}
	}
	writer.halt()
	select {
	case <-writer.done:
	case <-time.After(2 * time.Minute):
		t.Fatal("the file writer did not stop: I/O on the mapping is stuck")
	}
	unmountAtCleanup(t, dir)
	for i := len(names) - 1; i >= 0; i-- {
		if !present(names[i]) {
			continue
		}
		var err error
		for range 50 {
			if err = runSuite.Remover.RemoveMapping(names[i]); err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err != nil {
			t.Errorf("removing the mapping %s: %v", names[i], err)
		}
	}
}

// verifyAfterCrash maps the rotated volume afresh through each tool and
// checks every file. The first mount replays the journal of the filesystem
// the crash cut off, so the filesystem is checked after it.
func verifyAfterCrash(t *testing.T, loopDev string, hashes map[string][sha256.Size]byte) {
	t.Helper()
	for tool, activate := range map[string]func(*testing.T, string, string){
		"cryptsetup": activateCryptsetup, "library": activateLibrary,
	} {
		func() {
			name := runVolume(t, "cross-verify-"+tool)
			activate(t, loopDev, name)
			defer releaseVolume(t, name)
			path := "/dev/mapper/" + name
			dir := t.TempDir()
			mountMapping(t, path, dir)
			defer unmountAtCleanup(t, dir)
			checkFiles(t, dir, hashes)
			unmount(t, dir)
			if err := harness.CheckFilesystem(path, harness.FilesystemExt4, false); err != nil {
				t.Fatalf("fsck through %s after the rotation: %v", tool, err)
			}
		}()
	}
}

// requireRotated fails unless the header on loopDev is out of reencryption.
func requireRotated(t *testing.T, loopDev, who string) {
	t.Helper()
	_, m, err := harness.ReadCurrentHeader(loopDev)
	if err != nil {
		t.Fatalf("ReadCurrentHeader: %v", err)
	}
	if _, in, err := m.ReencryptState(); err != nil || in {
		t.Fatalf("%s left the volume in reencryption (%v)", who, err)
	}
}

// finishWithCryptsetup finishes the stopped rotation recorded on loopDev with
// cryptsetup, as a user would. cryptsetup resumes no run that stopped with a
// segment in reencryption until its repair has recovered that hot zone; a run
// stopped between zones is resumed as it is.
func finishWithCryptsetup(t *testing.T, loopDev string) {
	t.Helper()
	zones := func() []string {
		t.Helper()
		_, m, err := harness.ReadCurrentHeader(loopDev)
		if err != nil {
			t.Fatalf("ReadCurrentHeader: %v", err)
		}
		st, in, err := m.ReencryptState()
		if err != nil || !in {
			t.Fatalf("the header records no rotation to finish (in reencryption: %v, %v)", in, err)
		}
		return st.InReencryption
	}
	if hot := zones(); len(hot) > 0 {
		t.Logf("segments %v are in reencryption: cryptsetup repair, then resume", hot)
		cryptsetupRun(t, canonicalPassphrase, "repair", "--batch-mode", loopDev)
		if hot = zones(); len(hot) > 0 {
			t.Fatalf("cryptsetup repair left segments %v in reencryption", hot)
		}
	} else {
		t.Log("no segment is in reencryption: cryptsetup resume without repair")
	}
	cryptsetupRun(t, canonicalPassphrase, "reencrypt", "--resume-only", "--batch-mode", loopDev)
	requireRotated(t, loopDev, "cryptsetup")
}

// TestOnlineReencryptCrashFinishedByCryptsetup: this library's rotation of a
// mounted volume under load is killed and the power cut; cryptsetup finishes
// it, and every file synced before the rotation is intact.
func TestOnlineReencryptCrashFinishedByCryptsetup(t *testing.T) {
	requireRoot(t)
	requireCryptsetupDeclared(t)
	loopDev, name, dir := newOnlineVolume(t, "cross-ours")
	w := startFileWriter(t, dir, "f")
	w.waitFor(t, writerFiles)
	before := w.finish(t)

	load := startFileWriter(t, dir, "load-f")
	load.waitFor(t, 1)
	t.Cleanup(func() { cutPower(t, dir, load, name) })
	killRotatingChild(t, loopDev, name)
	cutPower(t, dir, load, name)

	finishWithCryptsetup(t, loopDev)
	verifyAfterCrash(t, loopDev, before)
}

// crashCryptsetupAttempts bounds how many volumes a case may use up before
// cryptsetup is stopped in the state the case needs.
const crashCryptsetupAttempts = 5

// crashCryptsetup kills cryptsetup's rotation of a mounted volume under load
// in the state stop describes and cuts the power. It returns the volume and
// the files synced before the rotation.
func crashCryptsetup(t *testing.T, base, resilience, hotzone string, stop rotationStop) (string, map[string][sha256.Size]byte) {
	t.Helper()
	for attempt := range crashCryptsetupAttempts {
		loopDev, name, dir := newOnlineVolumeBy(t, fmt.Sprintf("%s-%d", base, attempt), activateCryptsetup)
		w := startFileWriter(t, dir, "f")
		w.waitFor(t, writerFiles)
		before := w.finish(t)

		load := startFileWriter(t, dir, "load-f")
		load.waitFor(t, 1)
		// cryptsetup stacks these under name for the time of its run.
		helpers := []string{name + "-hotzone-forward", name + "-overlay"}
		stack := append(slices.Clone(helpers), name)
		t.Cleanup(func() { cutPower(t, dir, load, stack...) })
		killed := killCryptsetupRotation(t, loopDev, name, resilience, hotzone, stop, helpers)
		cutPower(t, dir, load, stack...)
		if killed {
			return loopDev, before
		}
	}
	t.Fatalf("cryptsetup was not stopped in the wanted state in %d runs", crashCryptsetupAttempts)
	return "", nil
}

// resumeHere finishes the rotation recorded on loopDev with this library.
func resumeHere(t *testing.T, loopDev string) error {
	t.Helper()
	v, err := luks2.Open(context.Background(), loopDev)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = v.Close() }()
	pass, err := enclave.NewMemoryCopy([]byte(canonicalPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pass.Destroy() }()
	nk, err := v.ResumeReencrypt(context.Background(), pass, luks2.ReencryptParams{})
	if err != nil {
		return err
	}
	nk.Destroy()
	return nil
}

// TestOnlineReencryptCryptsetupCrashFinishedHere: cryptsetup's rotation of a
// mounted volume under load is killed and the power cut; this library
// finishes it, and every file synced before the rotation is intact. The one
// run it does not finish is a checksum run that stopped with its hot zone
// written in part: that is refused with nothing changed, and cryptsetup
// finishes it. Each case steers the kill into the state it is about.
func TestOnlineReencryptCryptsetupCrashFinishedHere(t *testing.T) {
	requireRoot(t)
	requireCryptsetupDeclared(t)
	finishedHere := func(t *testing.T, loopDev string, before map[string][sha256.Size]byte) {
		t.Helper()
		if err := resumeHere(t, loopDev); err != nil {
			t.Fatalf("ResumeReencrypt of cryptsetup's run: %v", err)
		}
		requireRotated(t, loopDev, "this library")
		verifyAfterCrash(t, loopDev, before)
	}
	// Small hot zones make a run long enough to be stopped in the middle.
	t.Run("checksum", func(t *testing.T) {
		loopDev, before := crashCryptsetup(t, "cross-cs-checksum", luks2.ReencryptResilienceChecksum, "64k",
			rotationStop{near: rotationBetweenZones, at: rotationBetweenZones})
		finishedHere(t, loopDev, before)
	})
	t.Run("journal", func(t *testing.T) {
		loopDev, before := crashCryptsetup(t, "cross-cs-journal", luks2.ReencryptResilienceJournal, "64k",
			rotationStop{near: rotationMidRun, at: rotationMidRun})
		finishedHere(t, loopDev, before)
	})
	t.Run("checksum-torn-zone", func(t *testing.T) {
		// A zone this size takes longer to encrypt than its header takes to
		// read, so a stop finds it recorded and not yet written.
		loopDev, before := crashCryptsetup(t, "cross-cs-torn", luks2.ReencryptResilienceChecksum, "4M",
			rotationStop{near: rotationInZone, at: hotZoneStillOld})
		tearHotZone(t, loopDev)

		sum := deviceSum(t, loopDev)
		if err := resumeHere(t, loopDev); !errors.Is(err, luks2.ErrUnsupported) {
			t.Fatalf("ResumeReencrypt of a run stopped inside its hot zone: %v, want ErrUnsupported", err)
		}
		if deviceSum(t, loopDev) != sum {
			t.Fatal("the refused resume changed the volume")
		}
		finishWithCryptsetup(t, loopDev)
		verifyAfterCrash(t, loopDev, before)
	})
}
