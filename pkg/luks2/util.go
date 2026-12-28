// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"io"

	"github.com/jeremyhahn/go-luks2/internal/af"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/internal/kdf"
	"github.com/jeremyhahn/go-luks2/internal/secret"
)

// custody is where this package's key material is allocated and released; a variable only for fail-closed tests.
var custody = secret.System()

// afCodec is the anti-forensic codec this package splits and merges with: its
// custody, its randomness and its FIPS mode, read at the call so a test that
// substitutes one of them is honored.
func afCodec(sys volumeSys) af.Codec {
	return af.Codec{Custody: sys.custody, Rand: sys.cryptoRand, FIPS: sys.fipsMode()}
}

// kdfDeriver builds the internal/kdf.Deriver each KDF call runs through,
// reading the same custody and FIPS seams afCodec does.
func kdfDeriver(sys volumeSys) kdf.Deriver {
	return kdf.Deriver{Custody: sys.custody, FIPS: sys.fipsMode()}
}

// clearBytes securely zeros a byte slice. The clear builtin is a memclr the
// compiler cannot drop: the slice's memory outlives the call.
func clearBytes(b []byte) {
	clear(b)
}

// randomBytes generates cryptographically secure random bytes
func randomBytes(n int, cryptoRand io.Reader) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(cryptoRand, b); err != nil {
		return nil, &errs.Error{Kind: errs.ErrIO, Detail: "failed to generate random bytes", Err: err}
	}
	return b, nil
}

// parseSize parses a size string (e.g., "512", "4096") to int64
func parseSize(s string) (int64, error) {
	return header.ParseSize(s)
}

// formatSize formats an int64 size as a string
func formatSize(size int64) string {
	return header.FormatSize(size)
}

// alignTo aligns a value to the nearest multiple of alignment
func alignTo(value, alignment int64) int64 {
	if value%alignment == 0 {
		return value
	}
	return ((value / alignment) + 1) * alignment
}

// isPowerOf2 checks if a number is a power of 2
func isPowerOf2(n int) bool {
	return header.IsPowerOf2(n)
}
