// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package interop_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/jeremyhahn/go-luks2/test/internal/harness"
)

// zeroPassDetail is the part of Format's error that names the zero pass, so
// a failure in an earlier step does not pass for one in the pass.
const zeroPassDetail = "write zeros over the authenticated data area"

// TestFormatZeroPassWriteFailureLeavesNoMapping formats an integrity volume
// whose backing file cannot grow to its size: the file is sparse, on a tmpfs
// with room for the header and the dm-integrity metadata but not for the data
// area. The kernel fails the zero pass, and Format must report that, remove
// both layers and keep the header (docs/integrity/engineering.md).
func TestFormatZeroPassWriteFailureLeavesNoMapping(t *testing.T) {
	defer parallel(t)()

	image := filepath.Join(smallTmpfs(t, 40), "zeropass.img")
	if err := os.WriteFile(image, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(image, 96<<20); err != nil {
		t.Fatal(err)
	}
	loop := attachLoop(t, image)
	t.Cleanup(func() { removeVolumeLayers(t, loop) })

	err := formatIntegrityError(context.Background(), loop)
	if !errors.Is(err, luks2.ErrIO) {
		t.Fatalf("Format on a device that runs out of space = %v, want luks2.ErrIO", err)
	}
	// EIO, not the tmpfs's ENOSPC: the block layer reports a failed write-back as EIO.
	if !errors.Is(err, unix.EIO) {
		t.Errorf("Format = %v, want the kernel's EIO as its cause", err)
	}
	if !strings.Contains(err.Error(), zeroPassDetail) {
		t.Errorf("Format = %v, want the failure in the zero pass (%q)", err, zeroPassDetail)
	}
	assertHeaderWithoutMappings(t, loop)
}

// TestFormatZeroPassCanceledLeavesNoMapping cancels the context while the
// zero pass writes through the stacked pair.
func TestFormatZeroPassCanceledLeavesNoMapping(t *testing.T) {
	defer parallel(t)()

	loop, _ := activationLoop(t, "zeropass.img", 256, nil)
	t.Cleanup(func() { removeVolumeLayers(t, loop) })

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		result <- formatIntegrityError(ctx, loop)
	}()
	// Format ends before the cleanup above removes what it left.
	defer func() { cancel(); <-finished }()

	deadline := time.Now().Add(2 * time.Minute)
	for {
		layers := liveZeroPass(t, loop)
		if layers != nil {
			cancel()
			// A run killed from here on leaves its mappings to the next run's reaper.
			for _, l := range layers {
				if err := runSuite.Ledger.Record(harness.KindMapping, l.name, l.uuid); err != nil {
					t.Fatal(err)
				}
			}
			break
		}
		select {
		case err := <-result:
			t.Fatalf("Format returned %v before the test saw its zero pass, so nothing was canceled", err)
		case <-time.After(time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("the zero pass did not start within 2 minutes")
		}
	}

	err := <-result
	if err == nil {
		t.Fatal("Format finished before the cancellation reached the zero pass; the volume is too small for this test")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Format canceled in the zero pass = %v, want context.Canceled", err)
	}
	if !strings.Contains(err.Error(), zeroPassDetail) {
		t.Errorf("Format = %v, want the cancellation in the zero pass (%q)", err, zeroPassDetail)
	}
	assertHeaderWithoutMappings(t, loop)
}

// smallTmpfs mounts a tmpfs of sizeMiB below the run root, and unmounts it
// after the cleanups registered later, a loop device's detach among them.
func smallTmpfs(t *testing.T, sizeMiB int) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "small")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", dir, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, fmt.Sprintf("size=%dm", sizeMiB)); err != nil {
		t.Fatalf("mounting a %d MiB tmpfs: %v", sizeMiB, err)
	}
	t.Cleanup(func() {
		// The kernel finishes a detach when the last opener, such as udev's probe, closes the device.
		var err error
		for range 100 {
			if err = unix.Unmount(dir, 0); !errors.Is(err, unix.EBUSY) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err != nil {
			t.Errorf("unmounting %s: %v", dir, err)
		}
	})
	return dir
}

// formatIntegrityError is formatIntegrityVolume for a Format expected to
// fail. It takes no testing.T, so another goroutine can run it.
func formatIntegrityError(ctx context.Context, device string) error {
	v, err := luks2.Open(context.Background(), device)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer func() { _ = v.Close() }()
	pass, err := enclave.NewMemoryCopy([]byte(matrixPassphrase))
	if err != nil {
		return err
	}
	defer func() { _ = pass.Destroy() }()
	p := formatParamsForTest(FormatOptions{KeySize: 256, PBKDFIterTime: 1})
	p.Integrity = "hmac(sha256)"
	return v.Format(ctx, pass, p)
}

// dmLayer is one live device-mapper device.
type dmLayer struct {
	name, uuid string
	dev        uint64
}

// volumeLayers lists the kernel's device-mapper devices that belong to the
// volume with headerUUID, the dm-crypt layer before the dm-integrity one.
func volumeLayers(t *testing.T, headerUUID string) []dmLayer {
	t.Helper()
	dirs, err := filepath.Glob("/sys/block/dm-*")
	if err != nil {
		t.Fatal(err)
	}
	id := strings.ReplaceAll(headerUUID, "-", "")
	var crypt, integrity []dmLayer
	for _, dir := range dirs {
		// A device removed since the listing has no attributes left.
		uuid, ok := sysfsAttribute(t, dir, "dm/uuid")
		if !ok {
			continue
		}
		isCrypt := strings.HasPrefix(uuid, "CRYPT-LUKS2-"+id+"-")
		if !isCrypt && !strings.HasPrefix(uuid, "CRYPT-SUBDEV-"+id+"-") {
			continue
		}
		name, ok := sysfsAttribute(t, dir, "dm/name")
		if !ok {
			continue
		}
		number, ok := sysfsAttribute(t, dir, "dev")
		if !ok {
			continue
		}
		var major, minor uint32
		if _, err := fmt.Sscanf(number, "%d:%d", &major, &minor); err != nil {
			t.Fatalf("%s/dev holds %q: %v", dir, number, err)
		}
		layer := dmLayer{name: name, uuid: uuid, dev: unix.Mkdev(major, minor)}
		if isCrypt {
			crypt = append(crypt, layer)
		} else {
			integrity = append(integrity, layer)
		}
	}
	return append(crypt, integrity...)
}

// sysfsAttribute reads one attribute, and reports false once its device is
// gone. Device-mapper answers EINVAL for a device it is deleting.
func sysfsAttribute(t *testing.T, dir, attribute string) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(filepath.Join(dir, attribute)))
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.EINVAL) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b)), true
}

// headerUUID returns the UUID in device's header, or false while it has none.
func headerUUID(device string) (string, bool) {
	hdr, _, err := harness.ReadHeader(device)
	if err != nil {
		return "", false
	}
	uuid := strings.TrimRight(string(hdr.UUID[:]), "\x00")
	return uuid, uuid != ""
}

// liveZeroPass returns both layers of the volume on device once this process
// is in the zero pass, and nil before that. The pass opens the dm-crypt layer
// and seeks to its end for the size, so a descriptor of this process at a
// non-zero position means the size is known and the writes follow.
func liveZeroPass(t *testing.T, device string) []dmLayer {
	t.Helper()
	uuid, ok := headerUUID(device)
	if !ok {
		return nil
	}
	layers := volumeLayers(t, uuid)
	if len(layers) != 2 {
		return nil
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		// Other tests close descriptors meanwhile; one that is gone is not the pass.
		var st unix.Stat_t
		if err := unix.Stat(filepath.Join("/proc/self/fd", fd.Name()), &st); err != nil {
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFBLK || st.Rdev != layers[0].dev {
			continue
		}
		info, err := os.ReadFile(filepath.Join("/proc/self/fdinfo", fd.Name()))
		if err != nil {
			continue
		}
		fields := strings.Fields(string(info))
		if len(fields) < 2 || fields[0] != "pos:" {
			t.Fatalf("fdinfo does not start with a position: %q", info)
		}
		if pos, err := strconv.ParseInt(fields[1], 10, 64); err == nil && pos > 0 {
			return layers
		}
	}
	return nil
}

// assertHeaderWithoutMappings requires that the kernel holds neither layer of
// the volume on device, and that its header still opens with the passphrase.
func assertHeaderWithoutMappings(t *testing.T, device string) {
	t.Helper()
	uuid, ok := headerUUID(device)
	if !ok {
		t.Fatalf("%s holds no readable header after the failed Format", device)
	}
	for _, l := range volumeLayers(t, uuid) {
		t.Errorf("the failed Format left the mapping %s (%s)", l.name, l.uuid)
	}
	if err := harness.TestKey(device, []byte(matrixPassphrase)); err != nil {
		t.Errorf("the header does not open with its passphrase after the failed Format: %v", err)
	}
}

// removeVolumeLayers removes what a failed test left of the volume on device,
// so that its loop device can be detached.
func removeVolumeLayers(t *testing.T, device string) {
	t.Helper()
	uuid, ok := headerUUID(device)
	if !ok {
		return
	}
	for _, l := range volumeLayers(t, uuid) {
		if err := runSuite.Remover.RemoveMapping(l.name); err != nil {
			t.Errorf("removing the leftover mapping %s: %v", l.name, err)
		}
	}
}
