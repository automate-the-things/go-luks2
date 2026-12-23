// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package cli_test

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/test/internal/harness"
)

// closeVolume runs `luks2 close` until the mapping is gone, and fails the test if it stays.
func closeVolume(t *testing.T, name string) {
	t.Helper()

	const timeout = 10 * time.Second
	deadline := time.Now().Add(timeout)
	for {
		_, present, err := runSuite.Remover.MappingIdentity(name)
		if err == nil && !present {
			return
		}
		_, stderr, closeErr := runCLI("close", name)
		if !time.Now().Before(deadline) {
			t.Errorf("mapping %q is still present after %s: lookup %v, close %v\n%s", name, timeout, err, closeErr, stderr)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// perMountOptions returns the options the kernel holds for the mount at
// mountPoint: field 6 of its /proc/self/mountinfo line.
func perMountOptions(t *testing.T, mountPoint string) []string {
	t.Helper()
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && fields[4] == mountPoint {
			return strings.Split(fields[5], ",")
		}
	}
	t.Fatalf("%s is not in /proc/self/mountinfo", mountPoint)
	return nil
}

// TestCLI_MountOptionsTheKernelHolds: `luks2 mount` mounts nosuid and nodev,
// and each --allow flag drops only its own option.
func TestCLI_MountOptionsTheKernelHolds(t *testing.T) {
	const passphrase = "cli-mount-options"
	loopDev, _ := blankLoop(t)
	if err := formatForTest(loopDev, passphrase); err != nil {
		t.Fatalf("format: %v", err)
	}

	keyFile := cliKeyFile(t, passphrase)
	name := runVolume(t, "cli-mount-options")
	// Registered after the loop device's cleanup, so it runs first.
	t.Cleanup(func() { closeVolume(t, name) })
	if err := runSuite.Ledger.ActivateRecordedAhead(runSuite.Remover, loopDev, name, func() error {
		_, stderr, err := runCLI("open", "--key-file", keyFile, loopDev, name)
		if err != nil {
			t.Logf("open: %s", stderr)
		}
		return err
	}); err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := harness.MakeFilesystem(name, "ext4", ""); err != nil {
		t.Fatalf("MakeFilesystem: %v", err)
	}

	for _, tc := range []struct {
		name          string
		flags         []string
		nosuid, nodev bool
	}{
		{"no flags", nil, true, true},
		{"allow-suid", []string{"--allow-suid"}, false, true},
		{"allow-dev", []string{"--allow-dev"}, true, false},
		{"both", []string{"--allow-suid", "--allow-dev"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mountPoint := t.TempDir()
			t.Cleanup(func() {
				mounted, err := harness.IsMounted(mountPoint)
				if err != nil {
					t.Errorf("IsMounted: %v", err)
				}
				if !mounted && err == nil {
					return
				}
				if err := harness.Unmount(mountPoint, 0); err != nil {
					t.Errorf("Unmount: %v", err)
				}
			})

			args := append([]string{"mount"}, tc.flags...)
			if _, stderr, err := runCLI(append(args, name, mountPoint)...); err != nil {
				t.Fatalf("luks2 mount %v: %v\n%s", tc.flags, err, stderr)
			}

			options := perMountOptions(t, mountPoint)
			if got := slices.Contains(options, "nosuid"); got != tc.nosuid {
				t.Errorf("nosuid = %v, want %v; the kernel holds %q", got, tc.nosuid, options)
			}
			if got := slices.Contains(options, "nodev"); got != tc.nodev {
				t.Errorf("nodev = %v, want %v; the kernel holds %q", got, tc.nodev, options)
			}
		})
	}
}
