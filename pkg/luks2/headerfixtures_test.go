// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"bytes"
	"context"
	"fmt"
	"os"

	"github.com/jeremyhahn/go-luks2/internal/device"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/header"
)

// Whole-path header helpers for this package's tests. The file has no build
// tag, so the integration tests reach them too.

// openDevice opens a device through sys.openFile (internal/device.Open), classifying failures such as ErrPermissionDenied.
func openDevice(op, path string, flag int, sys volumeSys) (*os.File, error) {
	return device.Open(context.Background(), op, path, flag, sys.openFile)
}

// readHeaderForTest reads and validates the primary header; JSON-null keyslots and tokens are removed and reported in DroppedNullEntries.
func readHeaderForTest(device string) (*header.BinaryHeader, *header.Metadata, error) {
	return readHeaderCopyWithSys(device, header.PrimaryHeaderOffset, defaultVolumeSys())
}

// readHeaderCopyWithSys reads and validates one header copy at a known offset,
// opening the device through sys.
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

// readHeaderForTestWithSys is readHeaderForTest, parameterized by sys so
// this package's tests can inject a seam the unparameterized helper has no
// room for.
func readHeaderForTestWithSys(device string, sys volumeSys) (*header.BinaryHeader, *header.Metadata, error) {
	return readHeaderCopyWithSys(device, header.PrimaryHeaderOffset, sys)
}

// readHeaderCopy reads and validates one header copy at a known offset.
func readHeaderCopy(device string, offset int64) (*header.BinaryHeader, *header.Metadata, error) {
	return readHeaderCopyWithSys(device, offset, defaultVolumeSys())
}

// readSecondaryHeaderForTest reads and validates the second header copy, which carries the SKUL magic.
func readSecondaryHeaderForTest(device string) (*header.BinaryHeader, *header.Metadata, error) {
	if err := validateDevicePath(device); err != nil {
		return nil, nil, err
	}
	f, err := openDevice("read the LUKS2 header", device, os.O_RDONLY, defaultVolumeSys())
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	hdr, metadata, err := header.ReadSecondaryHeaderFrom(f)
	return hdr, metadata, reclassifyUnsupportedChecksum(err)
}

// isLUKSForTest checks if a device or file contains a LUKS header (either LUKS1 or LUKS2).
// This is a pure Go implementation that doesn't require the cryptsetup CLI.
// It checks for LUKS magic bytes at offset 0.
func isLUKSForTest(device string) (bool, error) {
	return isLUKSForTestWithSys(device, defaultVolumeSys())
}

// isLUKSForTestWithSys is isLUKSForTest, parameterized by sys so this
// package's tests can inject a seam the unparameterized helper has no room
// for.
func isLUKSForTestWithSys(device string, sys volumeSys) (bool, error) {
	if err := validateDevicePath(device); err != nil {
		return false, err
	}

	f, err := openDevice("read the LUKS magic", device, os.O_RDONLY, sys)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()

	magic := make([]byte, header.MagicLen)
	n, err := f.Read(magic)
	if err != nil {
		return false, &errs.Error{Kind: errs.ErrIO, Detail: "failed to read device", Err: err}
	}
	if n < header.MagicLen {
		return false, nil // Too small to be LUKS
	}

	return bytes.Equal(magic, []byte(header.Magic)), nil
}

// isLUKS2ForTest checks if a device contains a LUKS2 header specifically.
// Returns true only for LUKS2 (not LUKS1).
func isLUKS2ForTest(device string) (bool, error) {
	return isLUKS2ForTestWithSys(device, defaultVolumeSys())
}

// isLUKS2ForTestWithSys is isLUKS2ForTest, parameterized by sys so this
// package's tests can inject a seam the unparameterized helper has no room
// for.
func isLUKS2ForTestWithSys(device string, sys volumeSys) (bool, error) {
	if err := validateDevicePath(device); err != nil {
		return false, err
	}

	f, err := openDevice("read the LUKS magic and version", device, os.O_RDONLY, sys)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()

	hdr := make([]byte, 8)
	n, err := f.Read(hdr)
	if err != nil {
		return false, &errs.Error{Kind: errs.ErrIO, Detail: "failed to read device", Err: err}
	}
	if n < 8 {
		return false, nil // Too small to be LUKS
	}

	if !bytes.Equal(hdr[:header.MagicLen], []byte(header.Magic)) {
		return false, nil // Not LUKS at all
	}

	version := uint16(hdr[6])<<8 | uint16(hdr[7])
	return version == header.Version, nil
}

// writeHeaderForTest writes a LUKS2 header to a device (acquires lock)
func writeHeaderForTest(device string, hdr *header.BinaryHeader, metadata *header.Metadata) error {
	return writeHeaderWithSys(device, hdr, metadata, defaultVolumeSys())
}

// writeHeaderWithSys is writeHeaderForTest, parameterized by sys so this
// package's tests can inject a seam the wrapper has no room for.
func writeHeaderWithSys(device string, hdr *header.BinaryHeader, metadata *header.Metadata, sys volumeSys) error {
	ctx := context.Background()
	if err := validateDevicePath(device); err != nil {
		return err
	}

	// Written through the descriptor the lock is held on, not a second open
	// of the path, which a re-pointed symlink could send elsewhere.
	lock, dev, err := lockKeyslotDevice(ctx, device, sys)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	return dev.writeHeader(ctx, hdr, metadata)
}

// volumeInfoForTest contains information about a LUKS volume
type volumeInfoForTest struct {
	UUID    string
	Label   string
	Version int
	Cipher  string
	// KeySize is the volume key size in BITS, as formatOptionsForTest.KeySize states
	// it: the key_size of a keyslot attested for the crypt segment, times 8.
	// It is 0 when no keyslot is attested for that segment.
	KeySize        int
	SectorSize     int
	ActiveKeyslots []int
	Metadata       *header.Metadata
}

// getVolumeInfoForTest extracts volume information from a LUKS device
func getVolumeInfoForTest(device string) (*volumeInfoForTest, error) {
	hdr, metadata, err := readHeaderForTest(device)
	if err != nil {
		return nil, err
	}

	info := &volumeInfoForTest{
		UUID:     string(bytes.TrimRight(hdr.UUID[:], "\x00")),
		Label:    string(bytes.TrimRight(hdr.Label[:], "\x00")),
		Version:  int(hdr.Version),
		Metadata: metadata,
	}

	// The lowest-id crypt segment in sorted order: the one Unlock maps.
	for _, segmentID := range header.SortedIDs(metadata.Segments) {
		if segment := metadata.Segments[segmentID]; segment != nil && segment.Type == "crypt" {
			info.Cipher = segment.Encryption
			info.SectorSize = segment.SectorSize
			info.KeySize = header.VolumeKeyBits(metadata, segmentID)
			break
		}
	}

	// Active keyslots, in the order unlock attempts them.
	for _, id := range header.KeyslotIDsInScanOrder(metadata.Keyslots) {
		var slotNum int
		if _, err := fmt.Sscanf(id, "%d", &slotNum); err == nil {
			info.ActiveKeyslots = append(info.ActiveKeyslots, slotNum)
		}
	}

	return info, nil
}
