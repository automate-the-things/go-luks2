// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package wipe_test

import (
	"os"
	"testing"

	"github.com/jeremyhahn/go-luks2/test/internal/harness"
)

// runSuite is the harness suite this process registered; see
// test/integration/luks2/runvolume_test.go for the full reasoning, which
// this package mirrors.
var runSuite *harness.Suite

// Unlock activates device as name, recorded in the run ledger first.
func Unlock(device string, passphrase []byte, name string) error {
	return runSuite.UnlockVolume(device, passphrase, name)
}

func runVolume(t *testing.T, base string) string {
	t.Helper()
	return runSuite.RunVolume(t, base)
}

func TestMain(m *testing.M) {
	suite, err := harness.BeginSuite(os.Stderr)
	if err != nil {
		os.Stderr.WriteString("integration suite: " + err.Error() + "\n")
		os.Exit(1)
	}
	runSuite = suite
	os.Exit(suite.Finish(m.Run(), os.Stderr))
}
