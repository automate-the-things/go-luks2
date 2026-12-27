// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package harness

import (
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// CreateImage creates a sparse image of sizeMiB under t.TempDir(), starting with
// fill when it is not nil, and returns its path.
func CreateImage(t *testing.T, name string, sizeMiB int, fill []byte) string {
	t.Helper()
	image := filepath.Join(t.TempDir(), name)
	f, err := os.Create(image) // #nosec G304 -- under t.TempDir()
	if err != nil {
		t.Fatalf("creating %s failed: %v", image, err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Errorf("closing %s failed: %v", image, err)
		}
	}()
	if err := f.Truncate(int64(sizeMiB) << 20); err != nil {
		t.Fatalf("sizing %s failed: %v", image, err)
	}
	if _, err := f.WriteAt(fill, 0); err != nil {
		t.Fatalf("filling %s failed: %v", image, err)
	}
	return image
}

// CanonicalImage creates a sparse 64 MiB image under t.TempDir().
func CanonicalImage(t *testing.T, name string) string {
	t.Helper()
	return CreateImage(t, name, 64, nil)
}

// AttachLoop attaches image to a loop device until the test ends. A device that
// cannot be detached fails the test.
func AttachLoop(t *testing.T, image string) string {
	t.Helper()
	loopDev, err := SetupLoopDevice(image)
	if err != nil {
		t.Fatalf("attaching %s failed: %v", image, err)
	}
	t.Cleanup(func() {
		if err := DetachLoopDevice(loopDev); err != nil {
			t.Errorf("detaching %s failed: %v", loopDev, err)
		}
	})
	return loopDev
}

// CreateLoop is CreateImage followed by AttachLoop.
func CreateLoop(t *testing.T, name string, sizeMiB int, fill []byte) (loopDev, image string) {
	t.Helper()
	image = CreateImage(t, name, sizeMiB, fill)
	return AttachLoop(t, image), image
}

// DeviceDigest is the SHA-256 of the first n bytes of device.
func DeviceDigest(t *testing.T, device string, n int64) [sha256.Size]byte {
	t.Helper()
	f, err := os.Open(device) // #nosec G304 -- a file or loop device the test created
	if err != nil {
		t.Fatalf("opening %s failed: %v", device, err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.CopyN(h, f, n); err != nil {
		t.Fatalf("reading %s failed: %v", device, err)
	}
	return [sha256.Size]byte(h.Sum(nil))
}
