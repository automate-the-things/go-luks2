// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package dmcrypt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"

	"golang.org/x/sys/unix"

	dmpkg "github.com/jeremyhahn/go-luks2/internal/dm"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/integrity"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// pkg/luks2 cannot import this package (it is imported by it), so
// Volume.Format reaches the data-area pass of an authenticated segment
// through the hook in internal/integrity.
func init() { integrity.SetDataFormatter(formatIntegrityDataHook) }

const (
	// integrityFormatSectors is the length of the table cryptsetup loads to
	// let the kernel write the superblock (INTEGRITY_format): eight sectors,
	// the 4096 bytes it zeroes first.
	integrityFormatSectors = 8

	// wipeChunk is the size of each zero write of the wipe pass; ctx is
	// checked between chunks.
	wipeChunk = 1 << 20
)

func formatIntegrityDataHook(ctx context.Context, volume, key any) error {
	v, _ := volume.(*luks2.Volume)
	k, _ := key.(*luks2.Key)
	return formatIntegrityData(ctx, v, k)
}

// formatIntegrityData formats the data area of a volume whose header holds
// an authenticated segment, in the order cryptsetup's luksFormat uses:
//
//  1. zero the superblock sectors at the segment offset;
//  2. load a short dm-integrity table over them so the kernel writes a
//     fresh superblock, then remove it (lib/integrity/integrity.c,
//     INTEGRITY_format);
//  3. activate the stacked dm-integrity + dm-crypt pair with the new key
//     under a temporary name;
//  4. write zeros over the whole of the top device, so every sector carries
//     a valid tag (the crypt_wipe_device pass of lib/setup.c);
//  5. tear both mappings down.
//
// Any failure tears down what was created. The header stays: formatting the
// volume again redoes both.
func formatIntegrityData(ctx context.Context, v *luks2.Volume, key *luks2.Key) error {
	const op = "Format"
	if v == nil || key == nil {
		return errs.At(pkgName, op, "", &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "volume and key are required"})
	}
	if err := ctxErr(ctx); err != nil {
		return errs.At(pkgName, op, "", err)
	}
	hdr, err := v.Header(ctx)
	if err != nil {
		return errs.At(pkgName, op, "", err)
	}
	target, err := v.Target(ctx, key)
	if err != nil {
		return errs.At(pkgName, op, "", err)
	}
	return formatIntegrityTarget(ctx, v.Path(), hdr.UUID(), target, key)
}

// formatIntegrityTarget runs the steps of formatIntegrityData for the
// device at path, whose header UUID and target were read already.
func formatIntegrityTarget(ctx context.Context, path, headerUUID string, target *luks2.Target, key *luks2.Key) error {
	const op = "Format"
	if target.Integrity == nil {
		return errs.At(pkgName, op, "", &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "the volume's segment is not authenticated"})
	}

	name := fmt.Sprintf("temporary-luks2-%d", os.Getpid())
	uuid := mappingUUID(headerUUID, name)
	difName, difUUID := name+integritySuffix, integrityUUID(headerUUID, name)

	// Steps 1 and 2: the kernel formats the superblock at table load.
	devNo := unix.Mkdev(target.Major, target.Minor)
	if err := sys.zeroIntegritySuperblock(path, devNo, target.Offset); err != nil {
		return errs.At(pkgName, op, "", &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "zero the dm-integrity superblock of " + path, Err: err})
	}
	fmtSB := dmpkg.IntegritySuperblock{ProvidedDataSectors: integrityFormatSectors, Flags: dmpkg.IntegrityFlagFixedPadding}
	difNo, created, err := activateIntegrityLayer(ctx, difName, difUUID, target, fmtSB)
	if created {
		err = errors.Join(err, rollback(context.WithoutCancel(ctx), difName, difUUID, difNo))
	}
	if err != nil {
		return errs.At(pkgName, op, "", err)
	}

	// Step 3: the superblock the kernel wrote sizes the stacked pair.
	sb, err := integritySuperblock(path, target)
	if err != nil {
		return errs.At(pkgName, op, "", err)
	}
	if _, err := activateIntegrityTarget(ctx, name, uuid, difUUID, target, sb, key); err != nil {
		return err // activateIntegrityTarget rolled both layers back
	}

	// Steps 4 and 5: the teardown runs whatever the wipe returned.
	werr := sys.wipeDevice(ctx, mapperNodePath(name))
	if werr != nil {
		werr = &errs.Error{Kind: errs.KindOf(werr, errs.ErrIO), Detail: "write zeros over the authenticated data area", Err: werr}
	}
	derr := Deactivate(context.WithoutCancel(ctx), name)
	if err := errors.Join(werr, derr); err != nil {
		return errs.At(pkgName, op, "", err)
	}
	return nil
}

// zeroIntegritySuperblock zeroes the integrityFormatSectors sectors at
// offset of the block device at path, after checking path is still devNo.
func zeroIntegritySuperblock(path string, devNo, offset uint64) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0) // #nosec G304 -- the volume's own path, checked against devNo below
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil { // #nosec G115 -- a file descriptor fits an int
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFBLK || uint64(st.Rdev) != devNo { //nolint:unconvert // Rdev is not uint64 on every GOARCH
		return &errs.Error{Kind: ErrDeviceChanged, Detail: "the volume's path no longer names the device its target was read from: " + path}
	}
	if offset > math.MaxInt64 {
		return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "segment offset past the largest file offset"}
	}
	if _, err := f.WriteAt(make([]byte, integrityFormatSectors*dmSectorSize), int64(offset)); err != nil {
		return err
	}
	return f.Sync()
}

// wipeDevice writes zeros over the whole of the device at path in
// wipeChunk writes, checking ctx between them, and syncs it.
func wipeDevice(ctx context.Context, path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0) // #nosec G304 -- the temporary mapping this package just created
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	zeros := make([]byte, wipeChunk)
	for off := int64(0); off < size; off += wipeChunk {
		if err := ctxErr(ctx); err != nil {
			return err
		}
		n := min(int64(wipeChunk), size-off)
		if _, err := f.WriteAt(zeros[:n], off); err != nil {
			return err
		}
	}
	return f.Sync()
}
