// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"context"
	"os"
)

// requireCacheMatchesMedium is requireCacheMatchesMediumOf on a descriptor it opens itself.
func requireCacheMatchesMedium(path string, sys volumeSys) error {
	f, err := openDevice("read the device", path, os.O_RDONLY, sys)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // read-only: a close error loses nothing
	return requireCacheMatchesMediumOf(context.Background(), f, path, sys)
}
