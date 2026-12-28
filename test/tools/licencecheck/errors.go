// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
)

// The reasons a module or the allowlist fails the check.
var (
	// ErrLicenceNotAllowed reports a license that is not on the allowlist and
	// that no exception admits for its module.
	ErrLicenceNotAllowed = errors.New("license is not on the allowlist")
	// ErrNoLicenceFile reports a module with no license file in its root.
	ErrNoLicenceFile = errors.New("no license file in the module root")
	// ErrLowCoverage reports a license file with too much text the classifier
	// does not recognize.
	ErrLowCoverage = errors.New("license text is not recognized")
	// ErrSourceMissing reports a module whose source is not in the module
	// cache and cannot be fetched, or whose root or license file cannot be read.
	ErrSourceMissing = errors.New("module source is missing")
	// ErrAllowlistSyntax reports an allowlist line the check cannot read, an
	// exception with a missing field included.
	ErrAllowlistSyntax = errors.New("malformed allowlist line")
	// ErrStaleException reports an exception that matches no checked module
	// and license.
	ErrStaleException = errors.New("exception matches no checked module and license")
)

// UsageError reports command-line arguments the command does not accept.
type UsageError struct {
	Msg string
}

func (e *UsageError) Error() string {
	return "usage: licencecheck [-dir module] [-allowlist file]: " + e.Msg
}

// ModuleError reports a module that fails the check: which one, at which
// version, under which license ("none" when no license was recognized). One
// module can fail with several of them. errors.Is matches the reason in Err. The
// failure of the go command or of a read is only text in Detail.
type ModuleError struct {
	Module  string
	Version string
	ID      string
	Detail  string
	Err     error
}

func (e *ModuleError) Error() string {
	msg := fmt.Sprintf("%s %s: license %s: %v", e.Module, e.Version, e.ID, e.Err)
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return msg
}

func (e *ModuleError) Unwrap() error { return e.Err }

// AllowlistError reports a line of the allowlist that fails the check.
type AllowlistError struct {
	Path string
	Line int
	Text string
	Err  error
}

func (e *AllowlistError) Error() string {
	return fmt.Sprintf("%s:%d: %v: %s", e.Path, e.Line, e.Err, e.Text)
}

func (e *AllowlistError) Unwrap() error { return e.Err }
