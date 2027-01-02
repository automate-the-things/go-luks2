// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import "errors"

var (
	// ErrUsage indicates surfacecompat was invoked with the wrong number of
	// operands.
	ErrUsage = errors.New("usage")

	// ErrMalformed indicates a list of approved breaks, a release record or a
	// listing surfacecompat cannot read, or one that leaves out what the
	// comparison needs.
	ErrMalformed = errors.New("malformed input file")

	// ErrNoRecord indicates a frozen tree without a release record, which
	// would otherwise compare with nothing and pass.
	ErrNoRecord = errors.New("the surfaces are frozen and no release is recorded")

	// ErrBroken indicates a public surface that no longer holds what the last
	// release had.
	ErrBroken = errors.New("a public surface breaks what the last release had")
)
