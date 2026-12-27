// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package dmcrypt_test

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/test/internal/harness"
)

var runSuite *harness.Suite

const canonicalPassphrase = harness.CanonicalPassphrase

// The shared harness helpers under the short names this package's tests use.
var (
	isActive                  = harness.MappingActive
	mappedPath                = harness.MappingPath
	mappingConfirmedGone      = harness.MappingConfirmedGone
	releaseVolume             = harness.CloseVolume
	requireRoot               = harness.RequireRoot
	requireCryptsetupDeclared = harness.RequireCryptsetup

	cryptsetupRun          = harness.RunCryptsetup
	formatWithLibraryCheap = harness.FormatWithLibraryCheap

	activationImage = harness.CreateImage
	attachLoop      = harness.AttachLoop
	activationLoop  = harness.CreateLoop
	deviceDigest    = harness.DeviceDigest
)

func runVolume(t *testing.T, base string) string {
	t.Helper()
	return runSuite.RunVolume(t, base)
}

// blockNodeRdev reports the device number of the block special file at
// path, the argument internal/dm.IsOurNode needs.
func blockNodeRdev(path string) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Rdev), nil //nolint:unconvert // Rdev is not uint64 on every GOARCH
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
