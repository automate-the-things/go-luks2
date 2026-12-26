// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package filesystem_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/dm"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/pkg/filesystem"
	"github.com/jeremyhahn/go-luks2/test/internal/harness"
)

// Mount and MakeFilesystem resolve a mapping name through dmcrypt.Lookup before forwarding to pkg/filesystem.

func TestMountUnmount(t *testing.T) {
	requireRoot(t)

	tmpfile, err := os.CreateTemp("", "luks-mount-*.img")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	volumePath := tmpfile.Name()
	defer os.Remove(volumePath)

	if err := tmpfile.Truncate(100 * 1024 * 1024); err != nil {
		t.Fatalf("Failed to truncate: %v", err)
	}
	tmpfile.Close()

	passphrase := []byte("test-mount-pass")
	volumeName := runVolume(t, "test-mount")

	if err := formatForTest(volumePath, passphrase); err != nil {
		t.Fatalf("Format failed: %v", err)
	}

	loopDev, err := harness.SetupLoopDevice(volumePath)
	if err != nil {
		t.Fatalf("Failed to setup loop device: %v", err)
	}
	defer harness.DetachLoopDevice(loopDev)

	defer releaseVolume(t, volumeName)
	if err := Unlock(loopDev, passphrase, volumeName); err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	defer releaseVolume(t, volumeName)

	if err := harness.MakeFilesystem(volumeName, "ext4", "test-label"); err != nil {
		t.Fatalf("Failed to create filesystem: %v", err)
	}

	mountPoint := filepath.Join(os.TempDir(), "luks-mount-test")
	if err := os.MkdirAll(mountPoint, 0755); err != nil {
		t.Fatalf("Failed to create mount point: %v", err)
	}
	defer os.RemoveAll(mountPoint)

	if err := harness.Mount(harness.MountOptions{Device: volumeName, MountPoint: mountPoint, FSType: "ext4"}); err != nil {
		t.Fatalf("Mount failed: %v", err)
	}

	mounted, err := harness.IsMounted(mountPoint)
	if err != nil {
		t.Fatalf("IsMounted check failed: %v", err)
	}
	if !mounted {
		t.Fatal("Volume should be mounted")
	}

	if err := harness.Unmount(mountPoint, 0); err != nil {
		t.Fatalf("Unmount failed: %v", err)
	}

	mounted, err = harness.IsMounted(mountPoint)
	if err != nil {
		t.Fatalf("IsMounted check failed: %v", err)
	}
	if mounted {
		t.Fatal("Volume should be unmounted")
	}
}

func TestMountErrors(t *testing.T) {
	requireRoot(t)

	dir := t.TempDir()
	existing := filepath.Join(dir, "target")
	if err := os.Mkdir(existing, 0o700); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		p     filesystem.MountParams
		kind  error
		cause error
	}{
		// mount(2) itself refuses a source that does not exist.
		{"missing-source", filesystem.MountParams{Source: filepath.Join(dir, "no-such-device"), Target: existing, Type: filesystem.Ext4}, errs.ErrIO, syscall.ENOENT},
		// Mount refuses a missing mount point before it calls mount(2).
		{"missing-target", filesystem.MountParams{Source: filepath.Join(dir, "no-such-device"), Target: filepath.Join(dir, "no-such-target"), Type: filesystem.Ext4}, filesystem.ErrInvalidArgument, os.ErrNotExist},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := filesystem.Mount(t.Context(), tt.p)
			if err == nil {
				_ = filesystem.Unmount(t.Context(), tt.p.Target, 0)
				t.Fatal("Mount succeeded, want an error")
			}
			var e *filesystem.Error
			if !errors.As(err, &e) {
				t.Fatalf("Mount = %v (%T), want a *filesystem.Error", err, err)
			}
			if e.Kind != tt.kind {
				t.Errorf("Mount error kind = %v, want %v (error: %v)", e.Kind, tt.kind, err)
			}
			if !errors.Is(err, tt.cause) {
				t.Errorf("Mount = %v, want its cause to be %v", err, tt.cause)
			}
		})
	}
}

func TestMountDetectsTheFilesystemOnTheDevice(t *testing.T) {
	requireRoot(t)

	volumePath := filepath.Join(t.TempDir(), "detect.img")
	if err := os.WriteFile(volumePath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(volumePath, 400<<20); err != nil { // xfs wants 300 MiB
		t.Fatal(err)
	}
	passphrase := []byte("detect-the-filesystem")
	if err := formatForTest(volumePath, passphrase); err != nil {
		t.Fatalf("Format: %v", err)
	}
	loopDev, err := harness.SetupLoopDevice(volumePath)
	if err != nil {
		t.Fatalf("SetupLoopDevice: %v", err)
	}
	defer harness.DetachLoopDevice(loopDev)

	volumeName := runVolume(t, "mount-detect")
	defer releaseVolume(t, volumeName)
	if err := Unlock(loopDev, passphrase, volumeName); err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	mountPoint := t.TempDir()

	if _, err := harness.DetectFilesystem(volumeName); !errors.Is(err, filesystem.ErrNotDetected) {
		t.Fatalf("DetectFilesystem on an empty mapping = %v, want ErrFilesystemNotDetected", err)
	}
	if err := harness.Mount(harness.MountOptions{Device: volumeName, MountPoint: mountPoint}); !errors.Is(err, filesystem.ErrNotDetected) {
		_ = harness.Unmount(mountPoint, 0)
		t.Fatalf("Mount with no type on an empty mapping = %v, want ErrFilesystemNotDetected", err)
	}

	if err := harness.MakeFilesystem(volumeName, string(harness.FilesystemXFS), "detected"); err != nil {
		t.Fatalf("MakeFilesystem xfs: %v", err)
	}
	if got, err := harness.DetectFilesystem(volumeName); err != nil || got != harness.FilesystemXFS {
		t.Fatalf("DetectFilesystem = %q, %v; want xfs", got, err)
	}

	if err := harness.Mount(harness.MountOptions{Device: volumeName, MountPoint: mountPoint}); err != nil {
		t.Fatalf("Mount with no type: %v", err)
	}
	defer func() {
		if err := harness.Unmount(mountPoint, 0); err != nil {
			t.Errorf("Unmount: %v", err)
		}
	}()

	if fsType := mountedType(t, mountPoint); fsType != "xfs" {
		t.Fatalf("%s is mounted as %q, want xfs", mountPoint, fsType)
	}
}

func unescapeMountField(field string) string {
	if !strings.Contains(field, "\\") {
		return field
	}
	var out strings.Builder
	out.Grow(len(field))
	for i := 0; i < len(field); {
		if field[i] == '\\' && i+3 < len(field) {
			if value, err := strconv.ParseUint(field[i+1:i+4], 8, 8); err == nil {
				out.WriteByte(byte(value))
				i += 4
				continue
			}
		}
		out.WriteByte(field[i])
		i++
	}
	return out.String()
}

func mountedType(t *testing.T, mountPoint string) string {
	t.Helper()
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		pre, post, ok := strings.Cut(line, " - ")
		fields, after := strings.Fields(pre), strings.Fields(post)
		if ok && len(fields) >= 5 && len(after) >= 1 && unescapeMountField(fields[4]) == mountPoint {
			return after[0]
		}
	}
	return ""
}

// mountOptions returns the per-mount options of mountPoint: field 6 of its /proc/self/mountinfo line.
func mountOptions(t *testing.T, mountPoint string) []string {
	t.Helper()
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && unescapeMountField(fields[4]) == mountPoint {
			return strings.Split(fields[5], ",")
		}
	}
	t.Fatalf("%s is not in /proc/self/mountinfo", mountPoint)
	return nil
}

// TestMountReadOnly: MS_RDONLY reaches the kernel, which then refuses a write.
func TestMountReadOnly(t *testing.T) {
	requireRoot(t)

	volumePath := filepath.Join(t.TempDir(), "readonly.img")
	if err := os.WriteFile(volumePath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(volumePath, 64<<20); err != nil {
		t.Fatal(err)
	}
	passphrase := []byte("mount-read-only")
	if err := formatForTest(volumePath, passphrase); err != nil {
		t.Fatalf("Format: %v", err)
	}
	loopDev, err := harness.SetupLoopDevice(volumePath)
	if err != nil {
		t.Fatalf("SetupLoopDevice: %v", err)
	}
	defer func() {
		if err := harness.DetachLoopDevice(loopDev); err != nil {
			t.Errorf("DetachLoopDevice: %v", err)
		}
	}()

	volumeName := runVolume(t, "mount-readonly")
	defer releaseVolume(t, volumeName)
	if err := Unlock(loopDev, passphrase, volumeName); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if err := harness.MakeFilesystem(volumeName, "ext4", ""); err != nil {
		t.Fatalf("MakeFilesystem: %v", err)
	}
	source, err := GetMappedDevicePath(volumeName)
	if err != nil {
		t.Fatalf("GetMappedDevicePath: %v", err)
	}

	mountPoint := t.TempDir()
	if err := filesystem.Mount(t.Context(), filesystem.MountParams{
		Source: source,
		Target: mountPoint,
		Type:   filesystem.Ext4,
		Flags:  syscall.MS_RDONLY,
	}); err != nil {
		t.Fatalf("Mount: %v", err)
	}
	defer func() {
		if err := harness.Unmount(mountPoint, 0); err != nil {
			t.Errorf("Unmount: %v", err)
		}
	}()

	if options := mountOptions(t, mountPoint); !slices.Contains(options, "ro") {
		t.Errorf("the kernel holds options %q for a read-only mount, want ro", options)
	}
	if err := os.WriteFile(filepath.Join(mountPoint, "file"), nil, 0o600); !errors.Is(err, syscall.EROFS) {
		t.Errorf("creating a file on a read-only mount = %v, want EROFS", err)
	}
}

// TestIsMappingMountedSeesAMountedMapping: IsMappingMounted resolves the mapping itself.
func TestIsMappingMountedSeesAMountedMapping(t *testing.T) {
	requireRoot(t)

	tmpfile, err := os.CreateTemp("", "luks-mapping-mounted-*.img")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	volumePath := tmpfile.Name()
	defer os.Remove(volumePath)
	if err := tmpfile.Truncate(100 * 1024 * 1024); err != nil {
		t.Fatalf("Failed to truncate: %v", err)
	}
	tmpfile.Close()

	passphrase := []byte("test-mapping-mounted-pass")
	if err := formatForTest(volumePath, passphrase); err != nil {
		t.Fatalf("Format failed: %v", err)
	}
	loopDev, err := harness.SetupLoopDevice(volumePath)
	if err != nil {
		t.Fatalf("SetupLoopDevice failed: %v", err)
	}
	defer harness.DetachLoopDevice(loopDev)

	name := runVolume(t, "mapping-mounted")
	defer releaseVolume(t, name)
	if err := Unlock(loopDev, passphrase, name); err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	if err := harness.MakeFilesystem(name, "ext4", ""); err != nil {
		t.Fatalf("MakeFilesystem failed: %v", err)
	}
	mountPoint := t.TempDir()
	if err := harness.Mount(harness.MountOptions{Device: name, MountPoint: mountPoint, FSType: "ext4"}); err != nil {
		t.Fatalf("Mount failed: %v", err)
	}
	t.Cleanup(func() { _ = harness.Unmount(mountPoint, 0) })

	if mounted, err := harness.IsMappingMounted(name); err != nil || !mounted {
		t.Fatalf("IsMappingMounted = %v, %v; want true while mounted at %s", mounted, err, mountPoint)
	}
	if mounted, err := harness.IsMounted(dm.MapperPath("/dev", name)); err != nil || mounted {
		t.Fatalf("IsMounted(%s) = %v, %v; the fixture no longer shows the old defect", dm.MapperPath("/dev", name), mounted, err)
	}

	if err := harness.Unmount(mountPoint, 0); err != nil {
		t.Fatalf("Unmount failed: %v", err)
	}
	if mounted, err := harness.IsMappingMounted(name); err != nil || mounted {
		t.Fatalf("IsMappingMounted = %v, %v after the unmount; want false", mounted, err)
	}
}
