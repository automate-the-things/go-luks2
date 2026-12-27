// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package harness

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// RequireRoot fails the calling test when not running as uid 0, never skips.
func RequireRoot(t *testing.T) {
	t.Helper()
	if uid := os.Getuid(); uid != 0 {
		t.Fatalf("THIS INTEGRATION TEST REQUIRES ROOT -- running as uid %d. "+
			"Use `make integration-test` (Docker, root by default) or "+
			"`make host-integration-test` (re-execs under sudo); do not invoke "+
			"`go test -tags=integration` directly from a non-root shell.", uid)
	}
}

// RequireCryptsetup fails the calling test when cryptsetup is not installed, never skips.
func RequireCryptsetup(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("cryptsetup"); err != nil {
		t.Fatalf("cryptsetup is not installed (%v). This tier DECLARES it -- "+
			"the integration stage of build/docker/devcontainer/Dockerfile installs cryptsetup-bin -- so its absence is a broken "+
			"environment, not a reason to report success. Nothing here was verified against a "+
			"third-party LUKS2 implementation.", err)
	}
}

// RequireRecordedTempRoot fails the calling test unless TMPDIR is set and
// t.TempDir() is below it. It returns TMPDIR, which BeginSuite points at the run
// root it recorded; it does not check that BeginSuite ran.
func RequireRecordedTempRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Clean(os.Getenv("TMPDIR"))
	if root == "" || root == "." {
		t.Fatal("TMPDIR is unset; the suite is allocating outside any recorded root")
	}
	got := filepath.Clean(t.TempDir())
	if !strings.HasPrefix(got, root+string(filepath.Separator)) {
		t.Fatalf("t.TempDir() returned %q, which is not under the recorded root %q", got, root)
	}
	return root
}
