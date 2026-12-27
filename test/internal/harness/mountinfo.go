// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package harness

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// MountedType returns the filesystem type mounted at mountPoint, or "" when
// nothing is.
func MountedType(t *testing.T, mountPoint string) string {
	t.Helper()
	fsType, _, _ := findMount(readMountInfo(t), mountPoint)
	return fsType
}

// PerMountOptions returns the per-mount options of mountPoint, and fails the
// test when nothing is mounted there.
func PerMountOptions(t *testing.T, mountPoint string) []string {
	t.Helper()
	_, options, ok := findMount(readMountInfo(t), mountPoint)
	if !ok {
		t.Fatalf("%s is not in /proc/self/mountinfo", mountPoint)
	}
	return options
}

func readMountInfo(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// findMount returns the type and the per-mount options of the first entry in
// mountInfo for mountPoint.
func findMount(mountInfo, mountPoint string) (fsType string, options []string, ok bool) {
	for _, line := range strings.Split(mountInfo, "\n") {
		mount, super, separated := strings.Cut(line, " - ")
		fields, superFields := strings.Fields(mount), strings.Fields(super)
		if separated && len(fields) >= 6 && len(superFields) >= 1 && unescapeMountField(fields[4]) == mountPoint {
			return superFields[0], strings.Split(fields[5], ","), true
		}
	}
	return "", nil, false
}

// unescapeMountField decodes the octal escapes mountinfo writes for space, tab,
// newline and backslash.
func unescapeMountField(field string) string {
	var out strings.Builder
	for i := 0; i < len(field); i++ {
		if field[i] == '\\' && i+3 < len(field) {
			if value, err := strconv.ParseUint(field[i+1:i+4], 8, 8); err == nil {
				out.WriteByte(byte(value))
				i += 3
				continue
			}
		}
		out.WriteByte(field[i])
	}
	return out.String()
}
