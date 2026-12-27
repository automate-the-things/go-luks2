// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package harness

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// cryptsetupLockDir is cryptsetup's default locking directory, as
// pkg/luks2/cryptsetuplock.go has it.
const cryptsetupLockDir = "/run/cryptsetup"

// RunCryptsetup runs cryptsetup with stdin and fails the test on a non-zero exit.
func RunCryptsetup(t *testing.T, stdin string, args ...string) {
	t.Helper()
	cmd := exec.Command("cryptsetup", args...) // #nosec G204 -- arguments are test constants and temp paths
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cryptsetup %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// FormatWithCryptsetupForced formats path with CanonicalPassphrase and an exact
// PBKDF2 iteration count -- the only way to produce a container carrying a count
// below the library's create floor, which no caller of pkg/luks2 can create
// otherwise.
func FormatWithCryptsetupForced(t *testing.T, path string, iterations int) {
	t.Helper()
	RunCryptsetup(t, CanonicalPassphrase, "luksFormat",
		"--type", "luks2",
		"--cipher", "aes-xts-plain64",
		"--key-size", "512",
		"--hash", "sha512",
		"--sector-size", "512",
		"--pbkdf", "pbkdf2",
		"--pbkdf-force-iterations", strconv.Itoa(iterations),
		"--batch-mode",
		path,
	)
}

// CryptsetupLockFile returns the lock file cryptsetup takes for the block device
// at path, named by its device number.
func CryptsetupLockFile(t *testing.T, path string) string {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	rdev := uint64(st.Rdev) // #nosec G115 -- a device number
	return filepath.Join(cryptsetupLockDir, fmt.Sprintf("L_%d:%d", unix.Major(rdev), unix.Minor(rdev)))
}
