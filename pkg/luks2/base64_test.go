// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2

import (
	"testing"
)

// TestDecodeBase64Error tests base64 decoding errors
func TestDecodeBase64Error(t *testing.T) {
	invalid := []string{
		"!!!invalid!!!",
		"not-base64-@#$%",
	}

	for _, str := range invalid {
		t.Run(str, func(t *testing.T) {
			_, err := decodeBase64(str)
			if err == nil {
				t.Fatal("Expected error for invalid base64")
			}
		})
	}
}
