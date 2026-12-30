// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import "errors"

// Sentinels for unusable gate inputs; each fails the gate. A file that cannot
// be opened or read matches none of them: its error wraps the one os returned.
var (
	// ErrProfileMalformed indicates a coverage profile that is empty, holds a
	// header and no blocks, or has a line that is not in the format
	// `go test -coverprofile` writes.
	ErrProfileMalformed = errors.New("malformed coverage profile")

	// ErrProfileConflict indicates two profiles that disagree on how many
	// statements one block holds, which means they were built from different
	// source and cannot be merged into one measurement.
	ErrProfileConflict = errors.New("coverage profiles disagree about a block")

	// ErrFloorsMalformed indicates a floors-file line the gate cannot parse, or
	// a second floor for the same package and tier.
	ErrFloorsMalformed = errors.New("malformed coverage floors file")

	// ErrUsage indicates the gate was invoked without the inputs it needs, or
	// with a flag it cannot parse or accept.
	ErrUsage = errors.New("usage")
)
