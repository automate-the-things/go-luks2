// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package device

import (
	"os"
	"testing"
)

// TestDropCache checks only that DropCache returns no error on an ordinary
// open file, not that any page was evicted.
func TestDropCache(t *testing.T) {
	f, err := os.CreateTemp("", "luks-device-dropcache-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(f.Name()); _ = f.Close() }()

	if err := DropCache(f); err != nil {
		t.Fatalf("DropCache: %v", err)
	}
}
