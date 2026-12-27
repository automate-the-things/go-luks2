// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package filesystem

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jeremyhahn/go-luks2/internal/errs"
)

// MakeParams contains filesystem-specific options for Make.
type MakeParams struct {
	// Label for the filesystem. ZFS ignores it.
	Label string

	// BlockSize in bytes, for ext4 only (0 = default). For xfs set
	// XFSParams.BlockSize.
	BlockSize int

	// Force passes the tool's force flag: -F to mkfs.ext4, -f to mkfs.xfs
	// and zpool create. Without it, mkfs.xfs and zpool create refuse a
	// device on which they find an existing filesystem.
	//
	// Do not rely on that refusal for the other types. mkfs.ext4 looks for
	// an existing filesystem only when it runs on a terminal, which it does
	// not here, and mkfs.fat has no such check. Both overwrite one even
	// when Force is false; call Detect first to find out.
	Force bool

	// Ext4 contains ext4-specific options. Nil means the defaults.
	Ext4 *Ext4Params

	// XFS contains xfs-specific options. Nil means the defaults.
	XFS *XFSParams

	// ZFS contains zfs-specific options. It is required for ZFS.
	ZFS *ZFSParams
}

// Ext4Params contains ext4-specific formatting options. A field left at its
// zero value is not passed to mkfs.ext4, which then uses its own default; a
// false bool does not turn a feature off.
type Ext4Params struct {
	// JournalSize in MB (0 = auto).
	JournalSize int

	// InodeSize in bytes (128, 256, 512) - default 256.
	InodeSize int

	// InodesPerGroup is ignored: Make does not pass it to mkfs.ext4.
	InodesPerGroup int

	// ReservedBlocksPercent, rounded to one decimal. 0 means the default,
	// 5%, and not that no blocks are reserved.
	ReservedBlocksPercent float64

	// StrideSize for RAID arrays, in filesystem blocks (0 = not set).
	StrideSize int

	// StripeWidth for RAID arrays, in filesystem blocks (0 = not set).
	StripeWidth int

	// DisableMetadataChecksums disables metadata checksums.
	DisableMetadataChecksums bool

	// EnableLargeDir enables large directory support (dir_index and
	// large_dir).
	EnableLargeDir bool

	// Enable64bit enables 64-bit block numbers.
	Enable64bit bool
}

// XFSParams contains xfs-specific formatting options. A field left at its
// zero value is not passed to mkfs.xfs, which then uses its own default; a
// false bool does not turn a feature off.
type XFSParams struct {
	// AgCount is the number of allocation groups (0 = auto).
	AgCount int

	// BlockSize in bytes (1024, 2048, 4096) - default 4096. mkfs.xfs refuses
	// 512 on a filesystem with metadata checksums, which is what Make creates.
	BlockSize int

	// InodeSize in bytes (512, 1024, 2048) - default 512. mkfs.xfs refuses
	// 256 for the same reason.
	InodeSize int

	// SectorSize in bytes (512, 4096) - default the sector size the device
	// reports.
	SectorSize int

	// LogSize in MB (0 = auto).
	LogSize int

	// RealTime is ignored: Make does not create a real-time subvolume.
	RealTime bool

	// RefLink enables reflink support (CoW).
	RefLink bool

	// BigTime enables timestamps beyond 2038.
	BigTime bool

	// NoAlign disables stripe unit alignment.
	NoAlign bool
}

// ZFSParams contains zfs-specific options. Make checks them before it runs a
// command and refuses a bad one with ErrInvalidArgument. An empty field is not
// passed on, and ZFS then uses its own default.
type ZFSParams struct {
	// PoolName is the name of the ZFS pool to create. It is required. It
	// begins with a letter, holds only letters, digits, "_", "-", ":" and
	// ".", and is not a name zpool reserves. A space is refused.
	PoolName string

	// DatasetName is the path, below the pool, of a dataset to create. Empty
	// or "root" creates the pool and no further dataset.
	DatasetName string

	// Compression algorithm (lz4, zstd, gzip, off), for the pool and the
	// dataset.
	Compression string

	// Ashift value for alignment (9=512, 12=4K, 13=8K), from 9 to 16.
	// 0 leaves the choice to zpool.
	Ashift int

	// RecordSize (128K default), for the pool and the dataset.
	RecordSize string

	// EnableDedup enables deduplication, for the pool and the dataset.
	EnableDedup bool

	// MountPoint for the pool: an absolute path, "none" or "legacy". Empty
	// means /PoolName. zpool create mounts the pool there unless it is
	// "none" or "legacy".
	MountPoint string

	// Features are the pool features to enable, without "feature@".
	Features []string

	// Properties are the pool properties to set (zpool create -o), not
	// dataset properties.
	Properties map[string]string
}

// typeOps is how one supported filesystem is created and checked.
type typeOps struct {
	// make creates the filesystem on devicePath.
	make func(ctx context.Context, devicePath string, p MakeParams) error

	// check checks the filesystem on devicePath, running its tools through
	// run, and interprets their exit status. See Repair for what repair
	// means for each type and what the result reports.
	check func(ctx context.Context, run commandRunner, devicePath string, repair bool) (CheckResult, error)
}

// dispatch holds the create and check implementation for every entry in
// supported, and for nothing else.
var dispatch = map[Type]typeOps{
	Ext4:  {make: makeExt4, check: checkExt4},
	XFS:   {make: makeXFS, check: checkXFS},
	ZFS:   {make: makeZFS, check: checkZFS},
	FAT32: {make: makeFAT32, check: checkFAT32},
}

// dispatchFor returns the implementation for t, or an error wrapping
// ErrUnsupported when t is not in Supported().
func dispatchFor(t Type) (typeOps, error) {
	to, ok := dispatch[t]
	if !ok {
		return typeOps{}, &Error{Kind: ErrUnsupported, Detail: fmt.Sprintf("%q", string(t))}
	}
	return to, nil
}

// Make creates a filesystem of type t on device, a device path (not a
// device-mapper mapping name). It destroys what the device holds; see
// MakeParams.Force for which types refuse an existing filesystem. It needs
// write access to the device, which in practice means root.
//
// A type outside Supported() is refused with ErrUnsupported, and ZFS options
// that are missing or not valid with ErrInvalidArgument, before a command is
// run. A tool that fails or cannot be started is a *CommandError (match it
// with errors.As); it also matches ErrTool when the tool is not available
// from a trusted location, and ctx's error when ctx ended the run.
//
// A tool that fails or is stopped part way can leave the device partly
// written. For ZFS, when the pool is created but its dataset is not, the pool
// stays on the device and the error says so. Create the dataset by hand, or
// destroy the pool before calling Make again.
func Make(ctx context.Context, device string, t Type, p MakeParams) (err error) {
	defer func() { err = errs.At("filesystem", "Make", device, err) }()
	if err := ctx.Err(); err != nil {
		return &Error{Kind: err}
	}
	to, err := dispatchFor(t)
	if err != nil {
		return err
	}
	return to.make(ctx, device, p)
}

// makeExt4 creates an ext4 filesystem.
func makeExt4(ctx context.Context, devicePath string, p MakeParams) error {
	args := []string{}

	if p.Label != "" {
		args = append(args, "-L", p.Label)
	}
	if p.BlockSize > 0 {
		args = append(args, "-b", fmt.Sprintf("%d", p.BlockSize))
	}
	if p.Force {
		args = append(args, "-F")
	}

	if p.Ext4 != nil {
		ext4 := p.Ext4

		if ext4.JournalSize > 0 {
			args = append(args, "-J", fmt.Sprintf("size=%d", ext4.JournalSize))
		}
		if ext4.InodeSize > 0 {
			args = append(args, "-I", fmt.Sprintf("%d", ext4.InodeSize))
		}
		if ext4.ReservedBlocksPercent > 0 {
			args = append(args, "-m", fmt.Sprintf("%.1f", ext4.ReservedBlocksPercent))
		}

		var extOpts []string
		if ext4.StrideSize > 0 {
			extOpts = append(extOpts, fmt.Sprintf("stride=%d", ext4.StrideSize))
		}
		if ext4.StripeWidth > 0 {
			extOpts = append(extOpts, fmt.Sprintf("stripe_width=%d", ext4.StripeWidth))
		}
		if len(extOpts) > 0 {
			args = append(args, "-E", strings.Join(extOpts, ","))
		}

		var features []string
		if ext4.Enable64bit {
			features = append(features, "64bit")
		}
		if ext4.EnableLargeDir {
			features = append(features, "dir_index", "large_dir")
		}
		if ext4.DisableMetadataChecksums {
			features = append(features, "^metadata_csum")
		}
		if len(features) > 0 {
			args = append(args, "-O", strings.Join(features, ","))
		}
	}

	// "--" ends the options, so the device is never read as one.
	args = append(args, "--", devicePath)

	output, err := sys.tools.Run(ctx, "mkfs.ext4", args...)
	return toolError("mkfs.ext4", output, err)
}

// makeXFS creates an XFS filesystem.
func makeXFS(ctx context.Context, devicePath string, p MakeParams) error {
	args := []string{}

	if p.Label != "" {
		args = append(args, "-L", p.Label)
	}
	if p.Force {
		args = append(args, "-f")
	}

	if p.XFS != nil {
		xfs := p.XFS

		if xfs.BlockSize > 0 {
			args = append(args, "-b", fmt.Sprintf("size=%d", xfs.BlockSize))
		}
		if xfs.SectorSize > 0 {
			args = append(args, "-s", fmt.Sprintf("size=%d", xfs.SectorSize))
		}
		if xfs.InodeSize > 0 {
			args = append(args, "-i", fmt.Sprintf("size=%d", xfs.InodeSize))
		}
		if xfs.AgCount > 0 {
			args = append(args, "-d", fmt.Sprintf("agcount=%d", xfs.AgCount))
		}
		if xfs.LogSize > 0 {
			args = append(args, "-l", fmt.Sprintf("size=%dm", xfs.LogSize))
		}

		var metaOpts []string
		if xfs.RefLink {
			metaOpts = append(metaOpts, "reflink=1")
		}
		if xfs.BigTime {
			metaOpts = append(metaOpts, "bigtime=1")
		}
		if len(metaOpts) > 0 {
			args = append(args, "-m", strings.Join(metaOpts, ","))
		}

		if xfs.NoAlign {
			args = append(args, "-d", "noalign")
		}
	}

	args = append(args, "--", devicePath)

	output, err := sys.tools.Run(ctx, "mkfs.xfs", args...)
	return toolError("mkfs.xfs", output, err)
}

// makeZFS creates a ZFS pool and dataset.
func makeZFS(ctx context.Context, devicePath string, p MakeParams) error {
	if p.ZFS == nil {
		return &Error{Kind: ErrInvalidArgument, Detail: "ZFS requires ZFS params to be specified"}
	}

	zfs := p.ZFS
	if zfs.PoolName == "" {
		return &Error{Kind: ErrInvalidArgument, Detail: "ZFS pool name is required"}
	}
	if err := validateZFSOptions(zfs); err != nil {
		return err
	}

	// Build zpool create command.
	args := []string{"create"}

	if p.Force {
		args = append(args, "-f")
	}
	if zfs.MountPoint != "" {
		args = append(args, "-m", zfs.MountPoint)
	}
	if zfs.Ashift > 0 {
		args = append(args, "-o", fmt.Sprintf("ashift=%d", zfs.Ashift))
	}

	// Pool properties, in key order so the command is the same every run.
	for _, key := range slices.Sorted(maps.Keys(zfs.Properties)) {
		args = append(args, "-o", key+"="+zfs.Properties[key])
	}

	// Dataset properties.
	var datasetProps []string
	if zfs.Compression != "" {
		datasetProps = append(datasetProps, fmt.Sprintf("compression=%s", zfs.Compression))
	}
	if zfs.RecordSize != "" {
		datasetProps = append(datasetProps, fmt.Sprintf("recordsize=%s", zfs.RecordSize))
	}
	if zfs.EnableDedup {
		datasetProps = append(datasetProps, "dedup=on")
	}
	for _, prop := range datasetProps {
		args = append(args, "-O", prop)
	}

	for _, feature := range zfs.Features {
		args = append(args, "-o", fmt.Sprintf("feature@%s=enabled", feature))
	}

	// Pool name and device, after "--" so neither is read as an option.
	args = append(args, "--", zfs.PoolName, devicePath)

	output, err := sys.tools.Run(ctx, "zpool", args...)
	if err != nil {
		return toolError("zpool create", output, err)
	}

	// Create the dataset if one is named.
	if zfs.DatasetName != "" && zfs.DatasetName != "root" {
		dsArgs := []string{"create"}
		for _, prop := range datasetProps {
			dsArgs = append(dsArgs, "-o", prop)
		}
		dsArgs = append(dsArgs, "--", zfs.PoolName+"/"+zfs.DatasetName)

		output, err = sys.tools.Run(ctx, "zfs", dsArgs...)
		if err != nil {
			// The pool is on the device by now, and destroying it is not Make's call.
			return &Error{
				Detail: fmt.Sprintf("the pool %q was created on %s and is still there, but its dataset %q was not",
					zfs.PoolName, devicePath, zfs.DatasetName),
				Err: toolError("zfs create", output, err),
			}
		}
	}

	return nil
}

// ZFS names and values follow zpool(8) and zfs(8) naming rules, so none can be read as an option.

// zfsReservedPoolPrefixes are the vdev keywords zpool(8) reserves: a pool may
// not be named, or begin with, any of them.
var zfsReservedPoolPrefixes = []string{"mirror", "raidz", "draid", "spare"}

// zfsReservedPoolNames are the further vdev class keywords a pool may not be
// named.
var zfsReservedPoolNames = []string{"log", "cache", "special", "dedup"}

// isZFSNameByte reports whether c may appear in a ZFS pool or dataset
// component: letters, digits, underscore, hyphen, colon and period.
func isZFSNameByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '_' || c == '-' || c == ':' || c == '.'
}

// zfsMaxNameLength is ZFS_MAX_DATASET_NAME_LEN less its terminating NUL.
const zfsMaxNameLength = 255

func invalidZFSOption(what, value, why string) error {
	return &Error{Kind: ErrInvalidArgument, Detail: fmt.Sprintf("ZFS %s %q %s", what, value, why)}
}

// validateZFSPoolName enforces zpool(8)'s pool naming rules: a letter first,
// then letters, digits, "_", "-", ":" and ".", and none of the reserved vdev
// keywords. A space is permitted by zpool and refused here.
func validateZFSPoolName(name string) error {
	if name == "" || len(name) > zfsMaxNameLength {
		return invalidZFSOption("pool name", name, "must be 1 to 255 bytes long")
	}
	if c := name[0]; (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
		return invalidZFSOption("pool name", name, "must begin with a letter")
	}
	for i := 0; i < len(name); i++ {
		if !isZFSNameByte(name[i]) {
			return invalidZFSOption("pool name", name, "may contain only letters, digits, _ - : and .")
		}
	}
	lower := strings.ToLower(name)
	for _, prefix := range zfsReservedPoolPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return invalidZFSOption("pool name", name, "begins with the reserved word "+prefix)
		}
	}
	if slices.Contains(zfsReservedPoolNames, lower) {
		return invalidZFSOption("pool name", name, "is a reserved word")
	}
	if len(lower) > 1 && lower[0] == 'c' && lower[1] >= '0' && lower[1] <= '9' {
		return invalidZFSOption("pool name", name, "begins with c and a digit, which zpool reserves for device names")
	}
	return nil
}

// validateZFSDatasetName enforces zfs(8)'s component rules on a dataset path
// below the pool: "/"-separated components of letters, digits, "_", "-", ":"
// and ".", none empty, none "." or "..", and none starting with "-".
func validateZFSDatasetName(name string) error {
	if len(name) > zfsMaxNameLength {
		return invalidZFSOption("dataset name", name, "is longer than 255 bytes")
	}
	for _, component := range strings.Split(name, "/") {
		if component == "" || component == "." || component == ".." || component[0] == '-' {
			return invalidZFSOption("dataset name", name, "has an empty, \".\", \"..\" or option-like component")
		}
		for i := 0; i < len(component); i++ {
			if !isZFSNameByte(component[i]) {
				return invalidZFSOption("dataset name", name, "may contain only letters, digits, _ - : . and /")
			}
		}
	}
	return nil
}

// validateZFSToken checks a key=value token: non-empty, letters, digits and _-:.@, not starting with "-".
func validateZFSToken(what, value string) error {
	if value == "" || value[0] == '-' {
		return invalidZFSOption(what, value, "must be non-empty and must not start with -")
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; !isZFSNameByte(c) && c != '@' {
			return invalidZFSOption(what, value, "may contain only letters, digits, _ - : . and @")
		}
	}
	return nil
}

// validateZFSOptions checks every ZFSParams field that reaches a command line.
func validateZFSOptions(zfs *ZFSParams) error {
	if err := validateZFSPoolName(zfs.PoolName); err != nil {
		return err
	}
	if zfs.DatasetName != "" && zfs.DatasetName != "root" {
		if err := validateZFSDatasetName(zfs.DatasetName); err != nil {
			return err
		}
	}
	if zfs.Ashift != 0 && (zfs.Ashift < 9 || zfs.Ashift > 16) {
		return invalidZFSOption("ashift", fmt.Sprint(zfs.Ashift), "must be between 9 and 16")
	}
	if mp := zfs.MountPoint; mp != "" && mp != "none" && mp != "legacy" && (!strings.HasPrefix(mp, "/") || strings.ContainsAny(mp, "\x00\n")) {
		return invalidZFSOption("mount point", mp, "must be an absolute path, \"none\" or \"legacy\"")
	}
	for _, check := range []struct{ what, value string }{
		{"compression", zfs.Compression},
		{"record size", zfs.RecordSize},
	} {
		if check.value != "" {
			if err := validateZFSToken(check.what, check.value); err != nil {
				return err
			}
		}
	}
	for _, feature := range zfs.Features {
		if err := validateZFSToken("feature", feature); err != nil {
			return err
		}
	}
	for key, value := range zfs.Properties {
		if err := validateZFSToken("property name", key); err != nil {
			return err
		}
		if strings.ContainsAny(value, "\x00\n") {
			return invalidZFSOption("property value for", key, "contains a NUL or newline")
		}
	}
	return nil
}

// makeFAT32 creates a FAT32 filesystem.
func makeFAT32(ctx context.Context, devicePath string, p MakeParams) error {
	args := []string{"-F", "32"}

	if p.Label != "" {
		args = append(args, "-n", p.Label)
	}

	args = append(args, "--", devicePath)

	output, err := sys.tools.Run(ctx, "mkfs.fat", args...)
	return toolError("mkfs.fat", output, err)
}
