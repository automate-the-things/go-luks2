// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2

import (
	"testing"
)

// TestClearBytes tests secure byte clearing
func TestClearBytes(t *testing.T) {
	data := []byte{0xFF, 0xAA, 0x55, 0x00}
	clearBytes(data)

	for i, b := range data {
		if b != 0 {
			t.Fatalf("Byte %d not cleared: %02x", i, b)
		}
	}
}
