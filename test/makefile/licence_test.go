// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package makefile

import (
	"strings"
	"testing"
)

// licenceCheckCommand is the command of the license gate.
const licenceCheckCommand = "go run ./test/tools/licencecheck"

// TestLintGatesRunsTheLicenceCheck: CI's Lint job runs `make lint-gates` on
// every non-draft pull request, so this is what makes the check a PR gate.
func TestLintGatesRunsTheLicenceCheck(t *testing.T) {
	stdout, stderr := runMake(t, environ(nil, nil), "--no-print-directory", "-n", "lint-gates")
	if !strings.Contains(stdout, licenceCheckCommand) {
		t.Errorf("make lint-gates does not run %q:\n%s%s", licenceCheckCommand, stdout, stderr)
	}
}

func TestCIRunsTheLicenceCheck(t *testing.T) {
	stdout, stderr := runMake(t, environ(nil, nil), "--no-print-directory", "-n", "ci")
	if !strings.Contains(stdout, licenceCheckCommand) {
		t.Errorf("make ci does not run %q:\n%s%s", licenceCheckCommand, stdout, stderr)
	}
}
