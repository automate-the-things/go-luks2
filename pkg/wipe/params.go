// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package wipe

// VerifyMode decides whether Sanitize reads the last pass back and compares
// it with what was written.
type VerifyMode uint8

const (
	// VerifyDefault leaves the decision to Params.Standard: verify if the
	// named standard calls for it, otherwise do not. With no Standard, this
	// is "do not verify".
	VerifyDefault VerifyMode = iota

	// VerifyAlways verifies regardless of what Standard would otherwise
	// decide.
	VerifyAlways

	// VerifyNever skips verification regardless of what Standard would
	// otherwise decide.
	VerifyNever
)

// Params configures a Sanitize call.
type Params struct {
	// Standard, if not NoStandard, supplies the pass sequence and the
	// default verification decision; it overrides Patterns.
	Standard Standard

	// Patterns is the pass sequence to use when Standard is NoStandard. An
	// empty sequence (the zero value) is a single Zeros pass.
	Patterns []Pattern

	// Verify overrides whatever Standard would otherwise decide.
	Verify VerifyMode

	// Discard issues TRIM/DISCARD for the whole device once every pass (and
	// any verification) has completed. Best effort: a device that does not
	// support it has already been overwritten, and Sanitize does not report
	// the failure.
	Discard bool

	// Progress, if not nil, is called after every chunk a pass or a
	// verification writes or reads.
	Progress func(Progress)
}

// Progress reports how far one pass, or the verification following it, has
// gone.
type Progress struct {
	// Pass is the 1-based index of the current pass, of Passes passes.
	// Verification counts as one more step after the last pass: it reports
	// Pass and Passes both as the number of passes plus one.
	Pass, Passes int

	// Written is how many bytes a pass has written, or a verification has
	// read, so far: it is reported after each chunk, in (0, Total], and
	// equals Total at the end of the pass or the verification. Verifying a
	// loop device reads the device and then what backs it, and Written
	// starts again for each of them.
	Written, Total int64

	// Pattern is the current pass's pattern.
	Pattern Pattern

	// Verifying reports whether this progress is from the read-back
	// verification rather than from a pass itself.
	Verifying bool
}
