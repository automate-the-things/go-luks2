// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package harness

import (
	"crypto/sha256"
	"os"
	"testing"
)

func TestCreateImageIsSizedAndFilled(t *testing.T) {
	fill := []byte("leading bytes")
	path := CreateImage(t, "filled.img", 2, fill)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 2<<20 {
		t.Errorf("size %d, want %d", info.Size(), 2<<20)
	}
	if got := DeviceDigest(t, path, int64(len(fill))); got != sha256.Sum256(fill) {
		t.Error("the image does not start with fill")
	}
	if got := DeviceDigest(t, path, 2<<20); got != sha256.Sum256(append(fill, make([]byte, 2<<20-len(fill))...)) {
		t.Error("the image is not zero after fill")
	}
}
