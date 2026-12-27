// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package loop_test

import (
	"os"
	"testing"

	"github.com/jeremyhahn/go-luks2/test/internal/harness"
)

// TestMain runs the tests between BeginSuite, which records this run's temp root
// and points TMPDIR at it, and Finish, which removes what this run recorded. The
// backing files of the loop devices are under that root.
func TestMain(m *testing.M) {
	suite, err := harness.BeginSuite(os.Stderr)
	if err != nil {
		os.Stderr.WriteString("integration suite: " + err.Error() + "\n")
		os.Exit(1)
	}
	os.Exit(suite.Finish(m.Run(), os.Stderr))
}

// TestSuiteAllocatesUnderTheRecordedTempRoot is the assertion that the
// recorded root is actually wired to where this suite allocates.
func TestSuiteAllocatesUnderTheRecordedTempRoot(t *testing.T) {
	harness.RequireRecordedTempRoot(t)
}
