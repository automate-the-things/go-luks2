// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package harness

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// CryptsetupVersion is the cryptsetup release the interop matrix is measured
// against. docs/cryptsetup-interop names the same one
// (TestTheInteropPagesNameTheMeasuredCryptsetup).
const CryptsetupVersion = "2.7.5"

// ErrCryptsetupVersion indicates an installed cryptsetup other than
// CryptsetupVersion, or one whose version could not be read.
var ErrCryptsetupVersion = errors.New("the installed cryptsetup is not the release the interop matrix states")

// CryptsetupVersionError names both versions. Got is what cryptsetup printed
// when no version could be read from it.
type CryptsetupVersionError struct {
	Got, Want string
	Err       error
}

func (e *CryptsetupVersionError) Error() string {
	msg := fmt.Sprintf("%s: installed %q, stated %q", ErrCryptsetupVersion.Error(), e.Got, e.Want)
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *CryptsetupVersionError) Unwrap() error { return e.Err }

func (e *CryptsetupVersionError) Is(target error) bool { return target == ErrCryptsetupVersion }

// RequireCryptsetupVersion runs `cryptsetup --version` and fails unless it
// prints CryptsetupVersion.
func RequireCryptsetupVersion() error {
	out, err := exec.Command("cryptsetup", "--version").CombinedOutput()
	if err != nil {
		return &CryptsetupVersionError{Got: strings.TrimSpace(string(out)), Want: CryptsetupVersion, Err: err}
	}
	return checkCryptsetupVersion(string(out))
}

// checkCryptsetupVersion reads "cryptsetup <version> [flags: ...]".
func checkCryptsetupVersion(out string) error {
	fields := strings.Fields(out)
	if len(fields) < 2 || fields[0] != "cryptsetup" {
		return &CryptsetupVersionError{Got: strings.TrimSpace(out), Want: CryptsetupVersion}
	}
	if fields[1] != CryptsetupVersion {
		return &CryptsetupVersionError{Got: fields[1], Want: CryptsetupVersion}
	}
	return nil
}
