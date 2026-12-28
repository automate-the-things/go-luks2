// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package fips

import "errors"

// ErrNotApproved indicates the requested algorithm, or the key size or key
// asked for with it, is not approved by the Go Cryptographic Module and is
// refused while the process runs in FIPS 140-3 mode. An AES-XTS key whose two
// halves are equal is one such key. See docs/fips/engineering.md.
var ErrNotApproved = errors.New("luks2: algorithm not approved in FIPS 140-3 mode")
