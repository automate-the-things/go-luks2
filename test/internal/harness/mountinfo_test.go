// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package harness

import (
	"slices"
	"testing"
)

func TestFindMountDecodesOctalEscapes(t *testing.T) {
	const mountInfo = `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
36 22 7:0 / /mnt/a\040b\134c ro,nosuid,noexec - vfat /dev/loop0 rw,errors=remount-ro
short line
`
	fsType, options, ok := findMount(mountInfo, `/mnt/a b\c`)
	if !ok || fsType != "vfat" || !slices.Equal(options, []string{"ro", "nosuid", "noexec"}) {
		t.Errorf("found %v: %q with %q", ok, fsType, options)
	}
	if _, _, ok := findMount(mountInfo, "/mnt/other"); ok {
		t.Error("found a mount that is not listed")
	}
	if got := unescapeMountField(`end\04`); got != `end\04` {
		t.Errorf("a truncated escape became %q", got)
	}
}

func TestMountHelpersReadTheRunningKernel(t *testing.T) {
	if got := MountedType(t, "/proc"); got != "proc" {
		t.Errorf("MountedType(/proc) = %q, want proc", got)
	}
	if got := MountedType(t, t.TempDir()); got != "" {
		t.Errorf("a plain directory reports %q mounted", got)
	}
	if got := PerMountOptions(t, "/proc"); !slices.Contains(got, "rw") && !slices.Contains(got, "ro") {
		t.Errorf("PerMountOptions(/proc) = %q, with neither rw nor ro", got)
	}
}
