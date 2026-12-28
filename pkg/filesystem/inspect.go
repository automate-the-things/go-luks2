// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package filesystem

import (
	"context"
	"fmt"

	"github.com/jeremyhahn/go-luks2/internal/errs"
)

// Info describes a filesystem, as blkid's cached export reports it.
// TotalSize, UsedSize, FreeSize and MountPoint are reserved for a future
// probe that reads them; Inspect does not populate them today. BlockSize is
// in bytes. A field blkid does not report is left at its zero value.
type Info struct {
	Type       Type
	Label      string
	UUID       string
	BlockSize  int
	TotalSize  uint64
	UsedSize   uint64
	FreeSize   uint64
	MountPoint string
}

// Inspect retrieves filesystem information from device, a device path (not
// a device-mapper mapping name), using blkid's cache. The cache can describe
// the device as it was before the last Make; Detect reads the device itself.
//
// Inspect reports whatever signature blkid names, so Info.Type can be one that
// is not a filesystem, such as "crypto_LUKS" or "swap".
//
// A blkid failure is an error matching ErrTool, both when blkid is not
// available from a trusted location and when it ran and exited nonzero, as it
// does for a device with no signature it knows. When ctx ended the run, the
// error matches ctx's error. It is never a *CommandError.
func Inspect(ctx context.Context, device string) (info *Info, err error) {
	defer func() { err = errs.At("filesystem", "Inspect", device, err) }()
	if err := ctx.Err(); err != nil {
		return nil, &Error{Kind: err}
	}

	output, err := sys.tools.Output(ctx, "blkid", "-o", "export", "--", device)
	if err != nil {
		return nil, &Error{Kind: errs.KindOf(err, ErrTool), Detail: "blkid failed", Err: err}
	}

	info = &Info{}
	for key, value := range exportFields(output) {
		switch key {
		case "TYPE":
			info.Type = Type(value)
		case "LABEL":
			info.Label = value
		case "UUID":
			info.UUID = value
		case "BLOCK_SIZE":
			_, _ = fmt.Sscanf(value, "%d", &info.BlockSize)
		}
	}

	return info, nil
}
