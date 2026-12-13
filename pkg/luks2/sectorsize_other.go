// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package luks2

import (
	"errors"
	"fmt"
	"os"
)

// blockLogicalSectorSize refuses: the logical sector size of a block device
// is queried with BLKSSZGET, which only Linux has.
func blockLogicalSectorSize(_ *os.File) (int, error) {
	return 0, fmt.Errorf("luks2: logical sector size of a block device: %w", errors.ErrUnsupported)
}
