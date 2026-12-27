// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/header"
)

// readHeaderCopyFrom reads one header copy through internal/header and folds
// header.ErrUnsupportedHeaderChecksum into the public ErrUnsupported.
func readHeaderCopyFrom(f io.ReaderAt, offset int64) (*header.BinaryHeader, *header.Metadata, error) {
	hdr, metadata, err := header.ReadHeaderCopyFrom(f, offset)
	return hdr, metadata, reclassifyUnsupportedChecksum(err)
}

// reclassifyUnsupportedChecksum maps header.ErrUnsupportedHeaderChecksum to the public ErrUnsupported.
func reclassifyUnsupportedChecksum(err error) error {
	if err != nil && errors.Is(err, header.ErrUnsupportedHeaderChecksum) {
		return &errs.Error{Kind: ErrUnsupported, Err: err}
	}
	return err
}

// checkHeaderWritable is header.CheckHeaderWritable with
// header.ErrMetadataTooLarge folded into the public ErrNoSpace.
func checkHeaderWritable(hdr *header.BinaryHeader, metadata *header.Metadata) error {
	return reclassifyMetadataTooLarge(header.CheckHeaderWritable(hdr, metadata))
}

// reclassifyMetadataTooLarge maps header.ErrMetadataTooLarge to the public ErrNoSpace.
func reclassifyMetadataTooLarge(err error) error {
	if err != nil && errors.Is(err, header.ErrMetadataTooLarge) {
		return &errs.Error{Kind: ErrNoSpace, Err: err}
	}
	return err
}

// encodeMetadata is header.EncodeMetadata with header.ErrMetadataTooLarge
// folded into the public ErrNoSpace.
func encodeMetadata(hdr *header.BinaryHeader, metadata *header.Metadata) ([]byte, int, error) {
	jsonData, area, err := header.EncodeMetadata(hdr, metadata)
	return jsonData, area, reclassifyMetadataTooLarge(err)
}

// encodeMetadataForHeader is header.EncodeMetadataForHeader with
// header.ErrMetadataTooLarge folded into the public ErrNoSpace.
func encodeMetadataForHeader(hdr *header.BinaryHeader, metadata *header.Metadata) ([]byte, int, error) {
	jsonData, area, err := header.EncodeMetadataForHeader(hdr, metadata)
	return jsonData, area, reclassifyMetadataTooLarge(err)
}

// writeHeaderTo is header.WriteHeaderTo, supplying this package's syncDevice
// seam, with header.ErrMetadataTooLarge folded into the public ErrNoSpace.
func writeHeaderTo(f *os.File, hdr *header.BinaryHeader, metadata *header.Metadata, sync func(*os.File) error) error {
	return reclassifyMetadataTooLarge(header.WriteHeaderTo(f, hdr, metadata, sync))
}

// readHeaderForTest reads and validates the primary header; JSON-null keyslots and tokens are removed and reported in DroppedNullEntries.
func readHeaderForTest(device string) (*header.BinaryHeader, *header.Metadata, error) {
	return readHeaderCopy(device, header.PrimaryHeaderOffset)
}

// restorePrimaryHeaderCore rewrites the primary from the fully validated secondary read through f, refusing an intact, newer primary unless force; sequence id goes one above both.
func restorePrimaryHeaderCore(f *os.File, path string, force bool, sync func(*os.File) error) error {
	if err := requireLockableDevice(f, path); err != nil {
		return err
	}

	hdr, metadata, err := header.ReadSecondaryHeaderFrom(f)
	err = reclassifyUnsupportedChecksum(err)
	if err != nil {
		return &errs.Error{Kind: errs.KindOf(err, errs.ErrIO), Detail: "cannot restore the primary header", Err: err}
	}

	sequence := hdr.SequenceID
	if primary, _, err := header.ReadHeaderCopyFrom(f, header.PrimaryHeaderOffset); err == nil {
		if primary.SequenceID >= hdr.SequenceID && !force {
			return &errs.Error{Kind: ErrPrimaryHeaderCurrent, Detail: fmt.Sprintf(
				"%s: primary sequence id %d, secondary %d; the secondary copy is repaired by the next header write",
				path, primary.SequenceID, hdr.SequenceID)}
		}
		sequence = max(sequence, primary.SequenceID)
	}
	if sequence == math.MaxUint64 {
		return &errs.Error{Kind: ErrInvalidHeader, Detail: "the header sequence id is at its maximum and cannot be advanced past both copies"}
	}
	hdr.SequenceID = sequence + 1

	// The restore reproduces a copy already on the medium, so only header-wide rules apply.
	jsonData, area, err := encodeMetadata(hdr, metadata)
	if err != nil {
		return err
	}
	if err := header.ValidateHeaderWideStructure(area, metadata); err != nil {
		return err
	}
	return header.WriteEncodedHeader(f, hdr, jsonData, area, sync)
}

// readHeaderCopy reads and validates one header copy at a known offset.
func readHeaderCopy(device string, offset int64) (*header.BinaryHeader, *header.Metadata, error) {
	return readHeaderCopyWithSys(device, offset, defaultVolumeSys())
}

// readHeaderCopyWithSys is readHeaderCopy, parameterized by sys so this
// package's tests can inject a seam the unparameterized helper has no room
// for.
func readHeaderCopyWithSys(device string, offset int64, sys volumeSys) (*header.BinaryHeader, *header.Metadata, error) {
	if err := validateDevicePath(device); err != nil {
		return nil, nil, err
	}

	f, err := openDevice("read the LUKS2 header", device, os.O_RDONLY, sys)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()

	return readHeaderCopyFrom(f, offset)
}

// createBinaryHeader creates a new LUKS2 binary header from sys's cryptoRand
// and newUUID, so formatCore and this package's tests can supply their own.
func createBinaryHeader(opts formatOptionsForTest, sys volumeSys) (*header.BinaryHeader, error) {
	if err := validateMetadataSize(opts.MetadataSize); err != nil {
		return nil, err
	}
	return header.CreateBinaryHeader(sys.cryptoRand, sys.newUUID, header.NewHeaderParams{
		Label:        opts.Label,
		Subsystem:    opts.Subsystem,
		MetadataSize: opts.MetadataSize,
	})
}

// repairSecondaryHeader rewrites only the secondary from the primary at its sequence id, through the pinned descriptor; the caller holds the lock.
func repairSecondaryHeader(ctx context.Context, dev *keyslotDevice, hdr *header.BinaryHeader, metadata *header.Metadata) error {
	if err := dev.sys.keyslotWriteStep(ctx, dev, "repair the secondary LUKS2 header"); err != nil {
		return err
	}
	f := dev.file

	jsonData, area, err := encodeMetadataForHeader(hdr, metadata)
	if err != nil {
		return err
	}

	// The primary is durable before any secondary byte is written.
	if err := dev.sys.syncDevice(f); err != nil {
		return &errs.Error{Kind: errs.ErrIO, Detail: "failed to make the primary header durable before repairing the secondary", Err: err}
	}

	primary := *hdr
	primary.HeaderSize = uint64(area) // #nosec G115 -- HeaderAreaSizeForWrite bounds this to header.HeaderMaxSize
	if err := header.WriteSecondaryCopy(f, &primary, jsonData, area-header.HeaderSize, int64(area)); err != nil {
		return err
	}
	if err := dev.sys.syncDevice(f); err != nil {
		return &errs.Error{Kind: errs.ErrIO, Detail: "failed to sync the repaired secondary header", Err: err}
	}
	return nil
}
