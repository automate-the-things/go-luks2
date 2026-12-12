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

	"github.com/jeremyhahn/go-luks2/pkg/dmcrypt"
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
	nk, err := v.Reencrypt(ctx, key, luks2.ReencryptParams{
		Resilience: luks2.ReencryptResilienceJournal,
		Keyslots:   []luks2.ReencryptKeyslot{{Slot: 0, Pass: pass}},
		Mapping:    mapping,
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
	if _, err := dmcrypt.Activate(ctx, v, key, name); err != nil {
		t.Fatalf("Activate failed: %v", err)
	}
}

// fileWriter writes files into dir, each fsynced before its hash is kept,
// until stopped.
type fileWriter struct {
	dir    string
	mu     sync.Mutex
	hashes map[string][sha256.Size]byte
	err    error
	stop   chan struct{}
	done   chan struct{}
}

func startFileWriter(dir string) *fileWriter {
	w := &fileWriter{dir: dir, hashes: map[string][sha256.Size]byte{}, stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(w.done)
		for i := 0; ; i++ {
			select {
			case <-w.stop:
				return
			default:
			}
			if err := w.writeOne(fmt.Sprintf("f%05d", i)); err != nil {
				w.mu.Lock()
				w.err = err
				w.mu.Unlock()
				return
			}
		}
	}()
	return w
}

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
	w.mu.Lock()
	w.hashes[name] = sha256.Sum256(buf)
	w.mu.Unlock()
	return nil
}

func (w *fileWriter) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.hashes)
}

// finish stops the writer and returns what it wrote.
func (w *fileWriter) finish(t *testing.T) map[string][sha256.Size]byte {
	t.Helper()
	close(w.stop)
	select {
	case <-w.done:
	case <-time.After(2 * time.Minute):
		t.Fatal("the file writer did not stop: I/O on the mapping is stuck")
	}
	if w.err != nil {
		t.Fatalf("writing through the mapping failed: %v", w.err)
	}
	return w.hashes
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
	cryptsetupRun(t, canonicalPassphrase, "open", "--type", "luks2", "--key-file", "-", loopDev, name)
	defer cryptsetupRun(t, "", "close", name)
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
	return loopDev, name, dir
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

	w := startFileWriter(dir)
	v, key := openAndUnlock(t, loopDev, []byte(canonicalPassphrase))
	pass, err := enclave.NewMemoryCopy([]byte(canonicalPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pass.Destroy() }()
	writtenBefore := 0
	nk, err := v.Reencrypt(context.Background(), key, luks2.ReencryptParams{
		Resilience: luks2.ReencryptResilienceJournal,
		Keyslots:   []luks2.ReencryptKeyslot{{Slot: 0, Pass: pass}},
		Mapping:    name,
		Progress: func(luks2.ReencryptProgress) {
			if writtenBefore == 0 {
				writtenBefore = w.count()
			}
		},
	})
	if err != nil {
		w.finish(t)
		t.Fatalf("online Reencrypt: %v", err)
	}
	nk.Destroy()
	_ = v.Close()
	hashes := w.finish(t)
	if len(hashes) <= writtenBefore {
		t.Fatalf("no file was written while the rotation ran (%d files)", len(hashes))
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

	w := startFileWriter(dir)
	for w.count() < 16 {
		time.Sleep(10 * time.Millisecond)
	}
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
	nk, err := v.ResumeReencrypt(context.Background(), pass, luks2.ReencryptParams{Mapping: name})
	if err != nil {
		_ = v.Close()
		t.Fatalf("online ResumeReencrypt over the active mapping: %v", err)
	}
	nk.Destroy()
	_ = v.Close()

	// The resumed mapping serves I/O again under the new key.
	after := startFileWriter(dir)
	for after.count() < 4 {
		time.Sleep(10 * time.Millisecond)
	}
	for k, h := range after.finish(t) {
		before["post-"+k] = h
		if err := os.Rename(filepath.Join(dir, k), filepath.Join(dir, "post-"+k)); err != nil {
			t.Fatal(err)
		}
	}
	checkFiles(t, dir, before)
	closeOnline(t, name, dir)
	verifyUnderNewKey(t, loopDev, before)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal("the child ran into its timeout")
	}
}
