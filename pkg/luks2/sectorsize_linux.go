// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package luks2

import (
	"os"

	"golang.org/x/sys/unix"
)

// blockLogicalSectorSize queries a block device's logical sector size
// (BLKSSZGET).
func blockLogicalSectorSize(f *os.File) (int, error) {
	return unix.IoctlGetInt(int(f.Fd()), unix.BLKSSZGET)
}
