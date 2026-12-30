// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package loop_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/loop"
)

func TestSetupLoopDevice(t *testing.T) {
	tmpfile := filepath.Join(t.TempDir(), "test-loop.img")

	f, err := os.Create(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}
	if err := f.Truncate(10 * 1024 * 1024); err != nil {
		f.Close()
		t.Fatalf("Failed to truncate file: %v", err)
	}
	f.Close()

	dev, err := loop.Attach(context.Background(), tmpfile)
	if err != nil {
		t.Fatalf("Attach failed: %v", err)
	}
	defer dev.Detach(context.Background())

	if _, err := os.Stat(dev.Path()); err != nil {
		t.Fatalf("Loop device %s does not exist: %v", dev.Path(), err)
	}
	if !strings.HasPrefix(dev.Path(), "/dev/loop") {
		t.Fatalf("Expected loop device path to start with /dev/loop, got: %s", dev.Path())
	}
}

func TestSetupLoopDeviceErrors(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T) string
	}{
		{"nonexistent-file", func(t *testing.T) string { return "/nonexistent/path/to/file.img" }},
		{"directory-instead-of-file", func(t *testing.T) string { return t.TempDir() }},
		{"empty-file-path", func(t *testing.T) string { return "" }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.setup(t)
			dev, err := loop.Attach(context.Background(), path)
			if err == nil {
				if dev != nil {
					dev.Detach(context.Background())
				}
				t.Fatal("Expected error, got nil")
			}
		})
	}
}

func TestDetachLoopDeviceErrors(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T) string
	}{
		{"invalid-device-path", func(t *testing.T) string { return "/dev/nonexistent_loop999" }},
		{"empty-device-path", func(t *testing.T) string { return "" }},
		{
			"already-detached-device",
			func(t *testing.T) string {
				tmpfile := filepath.Join(t.TempDir(), "test-double-detach.img")
				f, err := os.Create(tmpfile)
				if err != nil {
					t.Fatalf("Failed to create file: %v", err)
				}
				if err := f.Truncate(10 * 1024 * 1024); err != nil {
					f.Close()
					t.Fatalf("Failed to truncate file: %v", err)
				}
				f.Close()

				dev, err := loop.Attach(context.Background(), tmpfile)
				if err != nil {
					t.Fatalf("Attach failed: %v", err)
				}
				if _, err := dev.Detach(context.Background()); err != nil {
					t.Fatalf("First detach failed: %v", err)
				}
				return dev.Path()
			},
		},
		{"not-a-loop-device", func(t *testing.T) string { return "/dev/null" }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.setup(t)

			dev, err := loop.Lookup(context.Background(), path)
			if err == nil {
				_, err = dev.Detach(context.Background())
			}
			if err == nil {
				t.Fatal("Expected error, got nil")
			}
		})
	}
}

func TestFindLoopDeviceNotFound(t *testing.T) {
	tmpfile := filepath.Join(t.TempDir(), "test-not-attached.img")

	f, err := os.Create(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}
	if err := f.Truncate(10 * 1024 * 1024); err != nil {
		f.Close()
		t.Fatalf("Failed to truncate file: %v", err)
	}
	f.Close()

	found, err := loop.Find(context.Background(), tmpfile)
	if err == nil {
		t.Fatalf("Expected error for unattached file, but found device: %s", found.Path())
	}
	if !errors.Is(err, loop.ErrNotFound) {
		t.Fatalf("Expected ErrNotFound, got: %v", err)
	}
}

// TestFindLoopDeviceFindsAFileNamedThroughASymlink: Find compares the backing
// file's device and inode, not its path, so a symlink to the file finds it too.
func TestFindLoopDeviceFindsAFileNamedThroughASymlink(t *testing.T) {
	tmpfile := filepath.Join(t.TempDir(), "symlinked.img")
	f, err := os.Create(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}
	if err := f.Truncate(4 * 1024 * 1024); err != nil {
		f.Close()
		t.Fatalf("Failed to truncate: %v", err)
	}
	f.Close()

	dev, err := loop.Attach(context.Background(), tmpfile)
	if err != nil {
		t.Fatalf("Attach failed: %v", err)
	}
	defer dev.Detach(context.Background())

	link := filepath.Join(t.TempDir(), "alias.img")
	if err := os.Symlink(tmpfile, link); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}

	found, err := loop.Find(context.Background(), link)
	if err != nil || found.Path() != dev.Path() {
		t.Fatalf("Find(%s) = %v, %v; want %s", link, found, err, dev.Path())
	}
}

func TestLoopDeviceMultiple(t *testing.T) {
	const numDevices = 5
	tmpDir := t.TempDir()

	devices := make([]*loop.Device, numDevices)
	files := make([]string, numDevices)

	defer func() {
		for _, dev := range devices {
			if dev != nil {
				dev.Detach(context.Background())
			}
		}
	}()

	for i := 0; i < numDevices; i++ {
		tmpfile := filepath.Join(tmpDir, "test-multi-"+string(rune('a'+i))+".img")
		files[i] = tmpfile

		f, err := os.Create(tmpfile)
		if err != nil {
			t.Fatalf("Failed to create file %d: %v", i, err)
		}
		if err := f.Truncate(10 * 1024 * 1024); err != nil {
			f.Close()
			t.Fatalf("Failed to truncate file %d: %v", i, err)
		}
		f.Close()

		dev, err := loop.Attach(context.Background(), tmpfile)
		if err != nil {
			t.Fatalf("Attach failed for file %d: %v", i, err)
		}
		devices[i] = dev
	}

	seen := make(map[string]bool)
	for i, dev := range devices {
		if seen[dev.Path()] {
			t.Fatalf("Duplicate loop device detected: %s", dev.Path())
		}
		seen[dev.Path()] = true

		if _, err := os.Stat(dev.Path()); err != nil {
			t.Fatalf("Loop device %d (%s) does not exist: %v", i, dev.Path(), err)
		}
	}

	for i, file := range files {
		found, err := loop.Find(context.Background(), file)
		if err != nil {
			t.Fatalf("Failed to find loop device for file %d: %v", i, err)
		}
		if found.Path() != devices[i].Path() {
			t.Fatalf("Found device %s for file %d does not match created device %s",
				found.Path(), i, devices[i].Path())
		}
	}
}

func TestLoopDeviceCleanup(t *testing.T) {
	tmpDir := t.TempDir()

	t.Run("detach-after-failed-operation", func(t *testing.T) {
		tmpfile := filepath.Join(tmpDir, "test-cleanup1.img")

		f, err := os.Create(tmpfile)
		if err != nil {
			t.Fatalf("Failed to create file: %v", err)
		}
		if err := f.Truncate(10 * 1024 * 1024); err != nil {
			f.Close()
			t.Fatalf("Failed to truncate file: %v", err)
		}
		f.Close()

		dev, err := loop.Attach(context.Background(), tmpfile)
		if err != nil {
			t.Fatalf("Attach failed: %v", err)
		}

		// Registered right after the attach, so a later t.Fatalf cannot leak the device.
		firstReleased := false
		t.Cleanup(func() {
			if firstReleased {
				return
			}
			if _, err := dev.Detach(context.Background()); err != nil {
				t.Errorf("Failed to release %s on the way out: %v", dev.Path(), err)
			}
		})

		// Attach the SAME FILE a second time: the kernel permits several
		// loop devices to share one backing file.
		second, err := loop.Attach(context.Background(), tmpfile)
		if err != nil {
			t.Fatalf("attaching %s to a second loop device should succeed: %v", tmpfile, err)
		}
		t.Cleanup(func() {
			if _, err := second.Detach(context.Background()); err != nil {
				t.Errorf("Failed to detach the second loop device %s: %v", second.Path(), err)
			}
		})

		if _, err := dev.Detach(context.Background()); err != nil {
			t.Fatalf("Failed to detach after failed operation: %v", err)
		}
		firstReleased = true
	})

	t.Run("detach-after-failed-operation-leaves-no-device", func(t *testing.T) {
		tmpfile := filepath.Join(tmpDir, "test-cleanup1.img")
		if _, err := os.Stat(tmpfile); err != nil {
			t.Fatalf("the previous subtest did not run, so this asserts nothing: %v", err)
		}
		if dev, err := loop.Find(context.Background(), tmpfile); err == nil {
			t.Fatalf("%s is still attached to %s after its subtest finished", dev.Path(), tmpfile)
		}
	})

	t.Run("resources-freed-after-detach", func(t *testing.T) {
		tmpfile := filepath.Join(tmpDir, "test-cleanup2.img")

		f, err := os.Create(tmpfile)
		if err != nil {
			t.Fatalf("Failed to create file: %v", err)
		}
		if err := f.Truncate(10 * 1024 * 1024); err != nil {
			f.Close()
			t.Fatalf("Failed to truncate file: %v", err)
		}
		f.Close()

		for i := 0; i < 3; i++ {
			dev, err := loop.Attach(context.Background(), tmpfile)
			if err != nil {
				t.Fatalf("Attach failed on iteration %d: %v", i, err)
			}
			if _, err := dev.Detach(context.Background()); err != nil {
				t.Fatalf("Detach failed on iteration %d: %v", i, err)
			}
		}
	})

	t.Run("defer-cleanup", func(t *testing.T) {
		tmpfile := filepath.Join(tmpDir, "test-cleanup3.img")

		f, err := os.Create(tmpfile)
		if err != nil {
			t.Fatalf("Failed to create file: %v", err)
		}
		if err := f.Truncate(10 * 1024 * 1024); err != nil {
			f.Close()
			t.Fatalf("Failed to truncate file: %v", err)
		}
		f.Close()

		var path string
		func() {
			dev, err := loop.Attach(context.Background(), tmpfile)
			if err != nil {
				t.Fatalf("Attach failed: %v", err)
			}
			path = dev.Path()
			defer func() {
				if _, err := dev.Detach(context.Background()); err != nil {
					t.Errorf("Defer detach failed: %v", err)
				}
			}()

			found, err := loop.Find(context.Background(), tmpfile)
			if err != nil {
				t.Fatalf("Failed to find loop device: %v", err)
			}
			if found.Path() != path {
				t.Fatalf("Found device %s does not match created device %s", found.Path(), path)
			}
		}()

		if _, err := loop.Find(context.Background(), tmpfile); err == nil {
			t.Fatal("Expected loop device to be detached after defer, but it still exists")
		}
	})
}

// TestDetachLoopDeviceStateReportsADeferredRelease checks the deferred release
// against a real kernel: while another descriptor holds the device, Detach
// waits out its bound and returns Deferred with no error, and the kernel
// releases the device once that descriptor closes.
func TestDetachLoopDeviceStateReportsADeferredRelease(t *testing.T) {
	tmpfile := filepath.Join(t.TempDir(), "test-deferred.img")

	f, err := os.Create(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}
	if err := f.Truncate(10 * 1024 * 1024); err != nil {
		f.Close()
		t.Fatalf("Failed to truncate file: %v", err)
	}
	f.Close()

	dev, err := loop.Attach(context.Background(), tmpfile)
	if err != nil {
		t.Fatalf("Attach failed: %v", err)
	}

	holder, err := os.OpenFile(dev.Path(), os.O_RDONLY, 0)
	if err != nil {
		_, _ = dev.Detach(context.Background())
		t.Fatalf("Failed to hold the loop device open: %v", err)
	}
	holderClosed := false
	defer func() {
		if !holderClosed {
			_ = holder.Close()
		}
	}()

	state, err := dev.Detach(context.Background())
	if err != nil {
		_ = holder.Close()
		holderClosed = true
		_, _ = dev.Detach(context.Background())
		t.Fatalf("Detach reported a failure for a device the kernel should have deferred: %v", err)
	}
	if state != loop.Deferred {
		_ = holder.Close()
		holderClosed = true
		_, _ = dev.Detach(context.Background())
		t.Fatalf("state = %v, want Deferred while another descriptor holds the device", state)
	}

	if err := holder.Close(); err != nil {
		t.Fatalf("Failed to release the holder: %v", err)
	}
	holderClosed = true

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := loop.Find(context.Background(), tmpfile); err != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("The association survived after the last holder was released")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestDetachLoopDeviceStateReportsAnImmediateRelease is the control for the
// deferred release: with no other holder, Detach returns Released.
func TestDetachLoopDeviceStateReportsAnImmediateRelease(t *testing.T) {
	tmpfile := filepath.Join(t.TempDir(), "test-immediate.img")

	f, err := os.Create(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}
	if err := f.Truncate(10 * 1024 * 1024); err != nil {
		f.Close()
		t.Fatalf("Failed to truncate file: %v", err)
	}
	f.Close()

	dev, err := loop.Attach(context.Background(), tmpfile)
	if err != nil {
		t.Fatalf("Attach failed: %v", err)
	}

	state, err := dev.Detach(context.Background())
	if err != nil {
		t.Fatalf("Detach returned error: %v", err)
	}
	if state != loop.Released {
		t.Errorf("state = %v, want Released for a device nothing else holds", state)
	}

	if found, err := loop.Find(context.Background(), tmpfile); err == nil {
		t.Errorf("device %s is still attached after Detach returned released", found.Path())
	}
}

// newBackingFile creates a 4 MiB file named name in dir and, when the test
// ends, detaches every loop device still backed by it.
func newBackingFile(t *testing.T, dir, name string) string {
	t.Helper()
	file := filepath.Join(dir, name)
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatalf("Failed to create %s: %v", file, err)
	}
	if err := os.Truncate(file, 4*1024*1024); err != nil {
		t.Fatalf("Failed to size %s: %v", file, err)
	}
	t.Cleanup(func() { detachAllBackedBy(t, file) })
	return file
}

// detachAllBackedBy detaches devices until none is backed by file. It looks
// the devices up by file, so it never touches one that has been reassigned.
func detachAllBackedBy(t *testing.T, file string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		dev, err := loop.Find(context.Background(), file)
		if errors.Is(err, loop.ErrNotFound) {
			return
		}
		if err == nil {
			_, err = dev.Detach(context.Background())
		}
		if time.Now().After(deadline) {
			t.Errorf("Cleanup could not release every loop device backed by %s; last error: %v", file, err)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestConcurrentAttachesGetDistinctDevices: callers racing for the number
// LOOP_CTL_GET_FREE names all succeed, each on a device of its own.
func TestConcurrentAttachesGetDistinctDevices(t *testing.T) {
	const attaches = 8
	dir := t.TempDir()

	files := make([]string, attaches)
	for i := range files {
		files[i] = newBackingFile(t, dir, fmt.Sprintf("contend-%d.img", i))
	}

	devices := make([]*loop.Device, attaches)
	attachErrs := make([]error, attaches)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range files {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			devices[i], attachErrs[i] = loop.Attach(context.Background(), files[i])
		}()
	}
	close(start)
	wg.Wait()

	for i, err := range attachErrs {
		if err != nil {
			t.Errorf("Attach(%s) failed under contention: %v", files[i], err)
		}
	}
	if t.Failed() {
		t.FailNow()
	}

	owner := make(map[string]string, attaches)
	for i, dev := range devices {
		if other, taken := owner[dev.Path()]; taken {
			t.Errorf("%s was returned for both %s and %s", dev.Path(), other, files[i])
		}
		owner[dev.Path()] = files[i]

		found, err := loop.Find(context.Background(), files[i])
		if err != nil {
			t.Errorf("Find(%s) failed: %v", files[i], err)
			continue
		}
		if found.Path() != dev.Path() {
			t.Errorf("%s is backed by %s, but Attach returned %s", found.Path(), files[i], dev.Path())
		}
	}

	for i, dev := range devices {
		state, err := dev.Detach(context.Background())
		if err != nil || state != loop.Released {
			t.Errorf("Detach of %s (%s) = %v, %v; want Released, nil", dev.Path(), files[i], state, err)
		}
	}
	for _, file := range files {
		if found, err := loop.Find(context.Background(), file); !errors.Is(err, loop.ErrNotFound) {
			t.Errorf("Find(%s) after detach = %v, %v; want ErrNotFound", file, found, err)
		}
	}
}

// TestDetachRefusesADeviceReassignedToAnotherFile: a Device whose number was
// released and attached to another file is refused, and that file stays
// attached.
func TestDetachRefusesADeviceReassignedToAnotherFile(t *testing.T) {
	dir := t.TempDir()
	fileA := newBackingFile(t, dir, "first.img")
	fileB := newBackingFile(t, dir, "second.img")

	stale := attachBothToOneNumber(t, fileA, fileB)

	if _, err := stale.Detach(context.Background()); !errors.Is(err, loop.ErrDeviceReassigned) {
		t.Errorf("Detach of the reassigned %s = %v, want ErrDeviceReassigned", stale.Path(), err)
	}

	found, err := loop.Find(context.Background(), fileB)
	if err != nil {
		t.Fatalf("%s is no longer attached after the refused detach: %v", fileB, err)
	}
	if found.Path() != stale.Path() {
		t.Errorf("%s is attached to %s after the refused detach, want %s", fileB, found.Path(), stale.Path())
	}
}

// attachBothToOneNumber attaches fileA, releases it through a second handle
// and attaches fileB to the same number. It returns the now stale handle for
// fileA. Another process can take the number in between, so it tries again
// from the start when fileB lands elsewhere.
func attachBothToOneNumber(t *testing.T, fileA, fileB string) *loop.Device {
	t.Helper()
	const attempts = 10
	for range attempts {
		stale, err := loop.Attach(context.Background(), fileA)
		if err != nil {
			t.Fatalf("Attach(%s) failed: %v", fileA, err)
		}
		other, err := loop.Lookup(context.Background(), stale.Path())
		if err != nil {
			t.Fatalf("Lookup(%s) failed: %v", stale.Path(), err)
		}
		if _, err := other.Detach(context.Background()); err != nil {
			t.Fatalf("Releasing %s through a second handle failed: %v", stale.Path(), err)
		}

		current, err := loop.Attach(context.Background(), fileB)
		if err != nil {
			t.Fatalf("Attach(%s) failed: %v", fileB, err)
		}
		if current.Path() == stale.Path() {
			return stale
		}
		t.Logf("%s went to %s, not the released %s; trying again", fileB, current.Path(), stale.Path())
		detachAllBackedBy(t, fileB)
		detachAllBackedBy(t, fileA)
	}
	t.Fatalf("%s never got the number %s had just released, in %d attempts: other processes kept taking it",
		fileB, fileA, attempts)
	return nil
}
