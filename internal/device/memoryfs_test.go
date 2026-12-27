// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package device

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestCacheIsTheStorage: memory filesystems yes, disk no, a missing path is an
// error.
func TestCacheIsTheStorage(t *testing.T) {
	if memory, err := CacheIsTheStorage(diskDir(t)); err != nil || memory {
		t.Fatalf("disk dir: %v, %v", memory, err)
	}
	if memory, err := CacheIsTheStorage(memoryDir(t)); err != nil || !memory {
		t.Fatalf("/dev/shm: %v, %v", memory, err)
	}
	if _, err := CacheIsTheStorage(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("a missing path reported a filesystem")
	}
}

// TestIsMemoryFilesystemMagic: tmpfs and ramfs, and nothing else -- including
// RAMFS_MAGIC, whose high bit is set, so it survives the int32 Statfs_t.Type
// of the 32-bit targets as the same 32 bits.
func TestIsMemoryFilesystemMagic(t *testing.T) {
	// The ramfs magic as the int32 f_type field of the 32-bit targets holds
	// it: a variable, as that field is, not a constant the compiler folds.
	var ramfsAsInt32 int32 = -2054924042
	for _, tc := range []struct {
		name  string
		magic uint32
		want  bool
	}{
		{"tmpfs", uint32(unix.TMPFS_MAGIC), true},
		{"ramfs", uint32(unix.RAMFS_MAGIC), true},
		{"ramfs through an int32 field", uint32(ramfsAsInt32), true}, // #nosec G115 -- the conversion under test
		{"ext4", uint32(unix.EXT4_SUPER_MAGIC), false},
		{"xfs", uint32(unix.XFS_SUPER_MAGIC), false},
		{"overlayfs", uint32(unix.OVERLAYFS_SUPER_MAGIC), false},
		{"zero", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsMemoryFilesystemMagic(tc.magic); got != tc.want {
				t.Fatalf("IsMemoryFilesystemMagic(%#x) = %v, want %v", tc.magic, got, tc.want)
			}
		})
	}
}
