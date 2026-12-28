// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"context"
	"encoding/binary"
	"io"

	"github.com/jeremyhahn/go-luks2/internal/device"
	"github.com/jeremyhahn/go-luks2/internal/header"
)

// Confirming that what is read through the page cache is on the medium; the I/O is in internal/device, the header size fields here.

// sysDevBlockRoot is where the kernel exposes each block device by its device
// number. A variable, like devDir, so this package's tests can stand a sysfs
// tree up for devices they cannot create.
var sysDevBlockRoot = device.DefaultSysDevBlockRoot

// readDirectAt is readDeviceDirect's default: an O_DIRECT read of up to n
// bytes from off, past the page cache.
func readDirectAt(ctx context.Context, path string, off int64, n int, openFile device.OpenFunc) ([]byte, error) {
	return device.ReadPastCache(ctx, "read the device past the page cache", path, off, n, openFile)
}

// requireCacheMatchesMediumOf refuses with ErrDeviceCacheStale if the header copies read through cached differ from the medium; path is for the reads past the cache.
func requireCacheMatchesMediumOf(ctx context.Context, cached io.ReaderAt, path string, sys volumeSys) error {
	sources, err := device.MediumSources(path, sysDevBlockRoot, sys.nodeRdev)
	if err != nil {
		return err
	}
	head, err := device.CompareRegion(ctx, cached, path, sources, header.HeaderSize, sys.readDeviceDirect)
	if err != nil {
		return err
	}
	if len(head) < header.HeaderSize {
		return nil
	}
	size := binary.BigEndian.Uint64(head[8:16])
	area, err := safeUint64ToInt(size)
	if err != nil || !header.IsLegalHeaderSize(size) {
		return nil
	}
	_, err = device.CompareRegion(ctx, cached, path, sources, 2*area, sys.readDeviceDirect)
	return err
}
