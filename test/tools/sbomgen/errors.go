// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import "errors"

// The reasons no SBOM is written.
var (
	// ErrNoVersion reports a call that does not say which release the SBOM is
	// for.
	ErrNoVersion = errors.New("no version given")
	// ErrNoBuildInfo reports a file the Go build information cannot be read
	// from.
	ErrNoBuildInfo = errors.New("no Go build information")
	// ErrOtherModule reports a binary whose main module is not this one.
	ErrOtherModule = errors.New("binary of another module")
	// ErrModuleList reports a module list without exactly one main module.
	ErrModuleList = errors.New("unusable module list")
	// ErrSameName reports two binaries whose SBOMs would have one file name.
	ErrSameName = errors.New("two binaries with one name")
)

// UsageError reports command-line arguments the command does not accept.
type UsageError struct {
	Msg string
}

func (e *UsageError) Error() string {
	return "usage: sbomgen -version tag (-binary file | -module dir) [-o file]: " + e.Msg
}
