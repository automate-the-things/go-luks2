// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2

import (
	"encoding/base64"
	"io"
)

// randomBase64 generates a base64-encoded random string.
func randomBase64(byteCount int, cryptoRand io.Reader) (string, error) {
	b, err := randomBytes(byteCount, cryptoRand)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}
