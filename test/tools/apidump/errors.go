// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import "errors"

var (
	// ErrUsage indicates apidump was invoked without a subcommand, with an
	// unknown one, or with the wrong number of operands.
	ErrUsage = errors.New("usage")

	// ErrParse indicates a Go file in the dumped directory, or in a package it
	// refers to, does not parse.
	ErrParse = errors.New("go source does not parse")

	// ErrNoAPI indicates a directory that declares no exported identifier,
	// which is a wrong path far more often than a real package. A directory
	// that does not exist, and a tree that holds no package, give it too.
	ErrNoAPI = errors.New("no exported API")

	// ErrMalformed indicates a dump, disposition or exceptions file line
	// apidump cannot read, or a dump line that would hold a tab or newline.
	ErrMalformed = errors.New("malformed input file")

	// ErrCoverage indicates a disposition file that does not cover its
	// baseline exactly.
	ErrCoverage = errors.New("dispositions do not cover the baseline exactly")

	// ErrDishonored indicates a disposition the current API does not match:
	// a KEEP identifier that is gone, or a RENAME/MOVE/UNEXPORT/DELETE
	// identifier that is still there under its old name.
	ErrDishonored = errors.New("the current API does not honor every disposition")

	// ErrNoDocs indicates a docs tree without a single feature directory,
	// which would otherwise document nothing and fail every export -- or,
	// worse, a tree read wrongly that a caller mistook for an empty one.
	ErrNoDocs = errors.New("no feature docs")

	// ErrUndocumented indicates an export no feature doc names and no
	// exception lists, or an exception that no longer applies.
	ErrUndocumented = errors.New("an export is not named in any feature doc")

	// ErrSurfaceChanged indicates a public package whose exported API differs
	// from the listing recorded for it, or a package or listing without the
	// other.
	ErrSurfaceChanged = errors.New("the exported API differs from its recorded listing")

	// ErrUndescribed indicates an exported declaration whose signature, type
	// or value apidump cannot work out, which would otherwise leave a gap the
	// surface check does not see.
	ErrUndescribed = errors.New("cannot describe an exported declaration")
)
