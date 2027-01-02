// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package filesystem

import (
	"context"
	"iter"
	"strings"

	"github.com/jeremyhahn/go-luks2/internal/errs"
)

// blkidNothingFound and blkidAmbivalent are exit statuses blkid(8) documents
// for a low-level probe (-p): it identified nothing, and it found more than
// one signature it cannot choose between.
//
// blkidNothingFound does not mean the device is empty. blkid from util-linux
// 2.41.5 also exits 2, with no output, when it finds more than one signature.
const (
	blkidNothingFound = 2
	blkidAmbivalent   = 8
)

// probeOutputRunner runs a probe program and returns its standard output only.
func probeOutputRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return sys.tools.Output(ctx, name, args...)
}

// Detect reports the filesystem on device, a device path (not a
// device-mapper mapping name), as blkid's low-level probe identifies it.
//
// It reads the device itself (blkid -p), never blkid's cache, which can
// describe a device as it was before the last Make.
//
// It refuses rather than guesses. Nothing identified, more than one
// signature, or a signature that is not a filesystem (another LUKS
// container, swap, a RAID or LVM member) is an error matching
// ErrNotDetected. The error names what was found when blkid reports it; blkid
// can fail to tell an empty device from one with more than one signature, and
// the error then says that it may be either.
//
// The Type is blkid's own name for the filesystem and need not be one in
// Supported(): ext2 and btrfs are reported as such, and a member of a ZFS
// pool is "zfs_member", not ZFS.
//
// Any other blkid failure, such as a device that cannot be opened, is a
// *CommandError (match it with errors.As). It also matches ErrTool when blkid
// is not available from a trusted location, and ctx's error when ctx ended
// the run. Reading the device needs read access to it, in practice root.
func Detect(ctx context.Context, device string) (Type, error) {
	if err := ctx.Err(); err != nil {
		return "", errs.At("filesystem", "Detect", device, &Error{Kind: err})
	}
	t, err := probeFilesystem(ctx, probeOutputRunner, device)
	return t, errs.At("filesystem", "Detect", device, err)
}

// probeFilesystem runs blkid's low-level probe on devicePath through run and
// interprets the result. See Detect.
func probeFilesystem(ctx context.Context, run commandRunner, devicePath string) (Type, error) {
	output, err := run(ctx, "blkid", "-p", "-o", "export", "--", devicePath)
	if err != nil {
		switch exitStatus(err) {
		case blkidNothingFound:
			return "", &Error{Kind: ErrNotDetected, Detail: devicePath + " may be empty or may carry more than one signature: blkid identified no filesystem on it; list its signatures with wipefs --no-act, which changes nothing, or name the type explicitly"}
		case blkidAmbivalent:
			return "", &Error{Kind: ErrNotDetected, Detail: devicePath + " carries more than one filesystem signature, and blkid cannot tell which is current; name the type explicitly"}
		default:
			return "", &CommandError{Command: "blkid", ExitCode: exitStatus(err), Output: string(output), Err: err}
		}
	}

	var fsType, usage string
	for key, value := range exportFields(output) {
		switch key {
		case "TYPE":
			fsType = value
		case "USAGE":
			usage = value
		}
	}

	if fsType == "" {
		return "", &Error{Kind: ErrNotDetected, Detail: "blkid reported no TYPE for " + devicePath}
	}
	if usage != "filesystem" {
		return "", &Error{Kind: ErrNotDetected,
			Detail: devicePath + " holds " + fsType + " (usage " + usageOrUnknown(usage) + "), which is not a mountable filesystem"}
	}
	return Type(fsType), nil
}

// exportFields yields the KEY=value lines of `blkid -o export` output in
// order, skipping any line without "=".
func exportFields(output []byte) iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		for line := range strings.SplitSeq(string(output), "\n") {
			key, value, ok := strings.Cut(line, "=")
			if ok && !yield(key, value) {
				return
			}
		}
	}
}

// usageOrUnknown spells an absent USAGE field for an error message.
func usageOrUnknown(usage string) string {
	if usage == "" {
		return "not reported"
	}
	return usage
}
