// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import "errors"

var (
	// ErrUsage indicates surfacecompat was invoked with the wrong number of
	// operands, or with a version no release has.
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

	// ErrUnmatched indicates an approved break that names no break of the tree.
	ErrUnmatched = errors.New("an approved break matches no difference from the last release")

	// ErrUnknownSurface indicates an approved break of a file that is no
	// public surface of the last release.
	ErrUnknownSurface = errors.New("an approved break names a surface the last release did not have")

	// ErrOtherRecord indicates a release record of another version than the
	// newest section of the changelog.
	ErrOtherRecord = errors.New("the release record is not of the newest release")

	// ErrOtherRelease indicates an approved break that names another release
	// than the one being prepared.
	ErrOtherRelease = errors.New("an approved break names another release")
)
