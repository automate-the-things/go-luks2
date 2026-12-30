// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

// Package dm provides the device-mapper mechanism a LUKS2 activation needs:
// the DM_DEV_CREATE ioctl, busy-retry around a removal, and the node
// placement and readiness wait that stand in for udev when it is absent.
//
// Every seam this package needs -- the clock, the device directory, and the
// node-identity check -- is a parameter, never a package-level variable: the
// caller (pkg/dmcrypt, through its sys state) supplies the state
// and this package stays reference-transparent.
package dm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/anatol/devmapper.go"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/internal/clock"
	"github.com/jeremyhahn/go-luks2/internal/errs"
)

// ControlPath is the device-mapper control node every dm ioctl is issued on.
const ControlPath = "/dev/mapper/control"

// RemoveRetryBudget and RemoveRetryInitialDelay bound RetryWhileBusy's backoff.
const (
	RemoveRetryBudget       = 3 * time.Second
	RemoveRetryInitialDelay = 20 * time.Millisecond
)

// DeviceReadyTimeout and DeviceReadyPollInterval bound WaitForDeviceReady's
// wait for udev; MappedNodeTimeout bounds MappedDevicePath's wait for a
// verified node. Both are unchanged from the budgets this package replaces.
const (
	DeviceReadyTimeout      = 3 * time.Second
	DeviceReadyPollInterval = 100 * time.Millisecond
	MappedNodeTimeout       = 5 * time.Second
)

// CreateTarget issues DM_DEV_CREATE and returns the device number from the
// kernel's reply.
//
// devmapper.Create performs the same ioctl and discards the reply, so the only
// way to learn the new target's DevNo through it is a second lookup by name --
// and between the two another process can remove the target and create its
// own under the same name. The reply is the one answer that cannot belong to
// anyone else, so the ioctl is issued here directly.
func CreateTarget(ctx context.Context, name, uuid string) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	var req unix.DmIoctl
	// The kernel would silently cut either string, and every identity check
	// after this compares against what it stored. Refused rather than cut, so
	// a caller that skipped its own name validation fails here.
	if len(name) >= len(req.Name) || len(uuid) >= len(req.Uuid) ||
		strings.IndexByte(name, 0) >= 0 || strings.IndexByte(uuid, 0) >= 0 {
		return 0, ErrNameTooLong
	}
	req.Version = [3]uint32{4, 0, 0}
	req.Data_size = unix.SizeofDmIoctl
	req.Data_start = unix.SizeofDmIoctl
	copy(req.Name[:len(req.Name)-1], name)
	copy(req.Uuid[:len(req.Uuid)-1], uuid)

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, &req); err != nil {
		return 0, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm ioctl DM_DEV_CREATE: marshal dm_ioctl", Err: err}
	}
	out := buf.Bytes()
	if err := controlIoctl(unix.DM_DEV_CREATE, "DM_DEV_CREATE", out); err != nil {
		return 0, err
	}
	if err := binary.Read(bytes.NewReader(out), binary.NativeEndian, &req); err != nil {
		return 0, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm ioctl DM_DEV_CREATE: unmarshal dm_ioctl", Err: err}
	}
	return req.Dev, nil
}

// controlIoctl issues one device-mapper ioctl on the control node. buf is a
// marshaled struct dm_ioctl (req below) followed by its Data_size payload.
func controlIoctl(cmd uintptr, op string, buf []byte) error {
	if len(buf) < unix.SizeofDmIoctl {
		return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm ioctl " + op + ": short request"}
	}
	control, err := os.Open(ControlPath)
	if err != nil {
		return err
	}
	defer func() { _ = control.Close() }()

	// #nosec G103 -- the dm ioctl ABI takes a pointer to struct dm_ioctl, and
	// req is exactly that struct (Data_size covers it and no more).
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, control.Fd(), cmd, uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		return os.NewSyscallError("dm ioctl "+op, errno)
	}
	return nil
}

// RetryWhileBusy runs attempt until it stops reporting EBUSY or the budget is
// spent, and reports how many times it ran.
//
// # The ATTEMPT is the caller's whole unit of work, not just the removal
//
// That is the point of the signature: whatever a caller must be sure of
// before removing has to be inside the thing being retried, so that a
// concurrent actor recreating the target mid-backoff is caught by every
// attempt rather than only the first.
//
// It reports the LAST error and leaves the meaning to the caller, because
// different callers face the same errno and owe the operator different
// answers.
func RetryWhileBusy(ctx context.Context, clk clock.Clock, attempt func() error) (attempts int, err error) {
	deadline := clk.Now().Add(RemoveRetryBudget)
	delay := RemoveRetryInitialDelay

	for {
		attempts++
		err = attempt()
		if err == nil || !errors.Is(err, unix.EBUSY) {
			return attempts, err
		}
		remaining := deadline.Sub(clk.Now())
		if remaining <= 0 {
			return attempts, err
		}
		// Clip the last wait to the remaining budget.
		t := clk.NewTimer(min(delay, remaining))
		select {
		case <-ctx.Done():
		case <-t.C():
		}
		t.Stop()
		if err := ctx.Err(); err != nil {
			return attempts, err
		}
		delay *= 2
	}
}

// PollUntil checks done until it reports true or timeout has passed on clk,
// sleeping interval between checks (the last sleep clipped to the deadline),
// and reports whether done ever did. It always checks at least once and
// checks once more at the deadline. A canceled ctx stops the wait and
// returns ctx.Err(); the met bool is meaningless when err is non-nil.
func PollUntil(ctx context.Context, clk clock.Clock, timeout, interval time.Duration, done func() bool) (met bool, err error) {
	deadline := clk.Now().Add(timeout)
	for {
		if done() {
			return true, nil
		}
		remaining := deadline.Sub(clk.Now())
		if remaining <= 0 {
			return false, nil
		}
		t := clk.NewTimer(min(interval, remaining))
		select {
		case <-ctx.Done():
		case <-t.C():
		}
		t.Stop()
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
}

// NodePath is the /dev/dm-N path for a minor, and MapperPath the
// /dev/mapper/<name> entry. Every caller goes through these rather than
// formatting the path itself, so the places that build them cannot drift.
func NodePath(devDir string, minor uint32) string { return fmt.Sprintf("%s/dm-%d", devDir, minor) }
func MapperPath(devDir, name string) string       { return fmt.Sprintf("%s/mapper/%s", devDir, name) }
func MapperDir(devDir string) string              { return devDir + "/mapper" }

// decodeDevNo splits a device-mapper device number into its major and minor,
// the exact inverse of the unix.Mkdev the caller uses to create nodes.
func decodeDevNo(devNo uint64) (major, minor uint32) {
	return unix.Major(devNo), unix.Minor(devNo)
}

// IsOurNode reports whether the node at path is the device info describes.
//
// A path that cannot be stat'd is NOT ours as far as this is concerned: the
// answer is unknown, and unlinking or trusting on an unknown is the failure
// mode being avoided. blockNodeRdev is the caller's seam for stat'ing a block
// node's device number.
func IsOurNode(blockNodeRdev func(path string) (uint64, error), path string, info *devmapper.DeviceInfo) bool {
	if info == nil {
		return false
	}
	rdev, err := blockNodeRdev(path)
	if err != nil {
		return false
	}
	major, minor := decodeDevNo(info.DevNo)
	return rdev == unix.Mkdev(major, minor)
}

// IsDanglingSymlink reports whether path is a symlink whose target does not
// resolve. Lstat sees the link itself; Stat follows it and fails when the
// target is gone.
func IsDanglingSymlink(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return false
	}
	_, err = os.Stat(path)
	return err != nil
}

// IsNoSuchDevice reports whether err is the kernel saying a dm target does
// not exist, as opposed to any other reason an inspection can fail.
//
// The distinction decides whether a caller reports a possible live plaintext
// mapping, so it is drawn on the ERRNO rather than on the message: a
// permission failure, a missing /dev/mapper/control or an interrupted syscall
// all leave the target's existence unknown and must not be read as absence.
// devmapper wraps its errno in *os.SyscallError, which errors.Is unwraps.
//
// ENOENT is deliberately NOT in this set: here it would come from opening
// /dev/mapper/control, not from the kernel's answer about the target. The
// kernel's answer for an unknown dm device is ENXIO.
func IsNoSuchDevice(err error) bool {
	return errors.Is(err, unix.ENXIO) || errors.Is(err, unix.ENODEV)
}

// RemoveMappingNodes deletes the device nodes a mapping left behind, and ONLY
// those that are still that mapping's.
//
// # Why each node is identified before it is unlinked
//
// A path is not an identity. The minor is decoded from a device number, so a
// decoding bug aims the unlink at some other device's node; and dm minors are
// RECYCLED, so a node may belong to a device created after this one went
// away. So each node is stat'd and its rdev compared with the DeviceInfo
// captured before the target was removed; only a match is unlinked.
//
// The one deliberate exception is a DANGLING /dev/mapper/<name> symlink: it
// cannot be stat'd, so it cannot be identified that way, but it names this
// mapping and points at nothing. A dangling symlink also cannot be mistaken
// for another live device, which is what makes the exception safe.
//
// Errors from the unlinks themselves stay ignored on purpose: a node may never
// have existed or may already have been reaped by udev, and neither changes
// the outcome the caller cares about, which is whether the dm target is gone.
func RemoveMappingNodes(ctx context.Context, devDir string, blockNodeRdev func(path string) (uint64, error), name string, info *devmapper.DeviceInfo) {
	if ctx.Err() != nil {
		return
	}
	// Remove the mapper entry first, while its target still resolves.
	mapperPath := MapperPath(devDir, name)
	if IsOurNode(blockNodeRdev, mapperPath, info) || IsDanglingSymlink(mapperPath) {
		_ = os.Remove(mapperPath)
	}

	if info == nil {
		return
	}
	_, minor := decodeDevNo(info.DevNo)
	dmPath := NodePath(devDir, minor)
	if IsOurNode(blockNodeRdev, dmPath, info) {
		_ = os.Remove(dmPath)
	}
}

// PlaceNode puts a new directory entry at path, made by create, REPLACING
// whatever is there.
//
// The entry is made under a temporary name in the same directory and renamed
// over path, so a reader sees the old entry or the new one and never a gap.
// It replaces rather than refuses because the only callers reach here after
// confirming the existing entry does NOT name the device dm reports: it is
// stale, and leaving it is how a mapping name comes to resolve to some other
// device.
func PlaceNode(ctx context.Context, path string, create func(tmp string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Replace only a symlink or block device; anything else is refused.
	if fi, err := os.Lstat(path); err == nil {
		mode := fi.Mode()
		staleCandidate := mode&os.ModeSymlink != 0 || (mode&os.ModeDevice != 0 && mode&os.ModeCharDevice == 0)
		if !staleCandidate {
			return &errs.Error{Kind: ErrNodeUnverified, Detail: "not a stale symlink or block device"}
		}
	}
	suffix, err := randomSuffix(8)
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".luks2-"+suffix)
	if err := create(tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// randomSuffix returns n random bytes hex-encoded for PlaceNode's temporary name.
func randomSuffix(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", &errs.Error{Kind: errs.ErrIO, Detail: "failed to generate a random suffix", Err: err}
	}
	return hex.EncodeToString(b), nil
}

// IntegritySuperblockSize is the bytes of the dm-integrity superblock read
// at the start of its area: one 512-byte sector.
const IntegritySuperblockSize = 512

// integrityMagic is the dm-integrity superblock magic (the kernel's
// SB_MAGIC, cryptsetup lib/integrity/integrity.h).
const integrityMagic = "integrt\x00"

// The dm-integrity superblock flags (kernel drivers/md/dm-integrity.c,
// cryptsetup lib/integrity/integrity.h) cryptsetup turns into table args.
const (
	IntegrityFlagFixedPadding = 1 << 3 // SB_FLAG_FIXED_PADDING
	IntegrityFlagFixedHMAC    = 1 << 4 // SB_FLAG_FIXED_HMAC
)

// integritySuperblockMaxVersion is the newest superblock layout the kernel
// writes (SB_VERSION_6); a later one is not read.
const integritySuperblockMaxVersion = 6

// IntegritySuperblock is the part of the dm-integrity superblock activation
// reads (struct superblock in drivers/md/dm-integrity.c, little-endian).
type IntegritySuperblock struct {
	Version             uint8
	TagBytes            uint16 // integrity_tag_size
	ProvidedDataSectors uint64 // provided_data_sectors: the data a mapping may expose
	Flags               uint32
	Log2SectorsPerBlock uint8 // block size = 512 << Log2SectorsPerBlock
}

// BlockSize returns the superblock's data block size in bytes.
func (s IntegritySuperblock) BlockSize() uint32 { return 512 << s.Log2SectorsPerBlock }

// ParseIntegritySuperblock decodes a dm-integrity superblock: magic
// "integrt", version 1 to 6, a nonzero tag size, a block size of 512 bytes
// to 4 KiB and a nonzero provided_data_sectors. maxDataSectors bounds
// provided_data_sectors by the area it sits in; a superblock that claims
// more than its area holds is refused, not mapped.
func ParseIntegritySuperblock(b []byte, maxDataSectors uint64) (IntegritySuperblock, error) {
	if len(b) < 32 {
		return IntegritySuperblock{}, &errs.Error{Kind: errs.ErrInvalidHeader,
			Detail: fmt.Sprintf("dm-integrity superblock: %d bytes, want at least 32", len(b))}
	}
	if string(b[:8]) != integrityMagic {
		return IntegritySuperblock{}, &errs.Error{Kind: errs.ErrInvalidHeader,
			Detail: "dm-integrity superblock: no \"integrt\" magic at the segment offset"}
	}
	sb := IntegritySuperblock{
		Version:             b[8],
		TagBytes:            binary.LittleEndian.Uint16(b[10:12]),
		ProvidedDataSectors: binary.LittleEndian.Uint64(b[16:24]),
		Flags:               binary.LittleEndian.Uint32(b[24:28]),
		Log2SectorsPerBlock: b[28],
	}
	switch {
	case sb.Version == 0 || sb.Version > integritySuperblockMaxVersion:
		return IntegritySuperblock{}, &errs.Error{Kind: errs.ErrInvalidHeader,
			Detail: fmt.Sprintf("dm-integrity superblock: version %d; versions 1 to %d are read", sb.Version, integritySuperblockMaxVersion)}
	case sb.TagBytes == 0:
		return IntegritySuperblock{}, &errs.Error{Kind: errs.ErrInvalidHeader, Detail: "dm-integrity superblock: a zero tag size"}
	case sb.Log2SectorsPerBlock > 3:
		return IntegritySuperblock{}, &errs.Error{Kind: errs.ErrInvalidHeader,
			Detail: fmt.Sprintf("dm-integrity superblock: log2 sectors per block %d; 0 to 3 (512 bytes to 4 KiB) are read", sb.Log2SectorsPerBlock)}
	case sb.ProvidedDataSectors == 0 || sb.ProvidedDataSectors > maxDataSectors:
		return IntegritySuperblock{}, &errs.Error{Kind: errs.ErrInvalidHeader,
			Detail: fmt.Sprintf("dm-integrity superblock: provided_data_sectors %d is outside 1..%d, the sectors of its area", sb.ProvidedDataSectors, maxDataSectors)}
	}
	return sb, nil
}

// IntegrityTable is a dm-integrity table line as cryptsetup loads it for a
// LUKS2 authenticated segment: no internal hash (dm-crypt supplies the
// tags), journal mode, and the device geometry. Lengths and offsets are in
// 512-byte sectors.
type IntegrityTable struct {
	Length        uint64 // sectors mapped: the superblock's provided_data_sectors
	BackendDevice string // "major:minor" of the device holding the segment
	BackendOffset uint64 // the segment offset, in sectors
	TagBytes      int
	BlockSize     int // the segment sector size, in bytes
	AllowDiscards bool
	FixPadding    bool
	FixHMAC       bool
}

// Params returns the target parameters, in the layout of cryptsetup's
// get_dm_integrity_params (lib/libdevmapper.c):
// "<dev> <offset> <tag_size> <mode> <#args> <args...>". cryptsetup's
// _dm_target_integrity/dm_integrity_target_set for a LUKS2 segment set no
// journal_sectors, interleave_sectors, buffer_sectors or internal_hash (the
// kernel reads the journal geometry from the superblock); the mode is 'J'
// (journal); block_size is the segment sector size; fix_padding and
// fix_hmac follow the superblock flags.
func (t IntegrityTable) Params() string {
	args := []string{fmt.Sprintf("block_size:%d", t.BlockSize)}
	if t.AllowDiscards {
		args = append(args, "allow_discards")
	}
	if t.FixPadding {
		args = append(args, "fix_padding")
	}
	if t.FixHMAC {
		args = append(args, "fix_hmac")
	}
	return fmt.Sprintf("%s %d %d J %d %s", t.BackendDevice, t.BackendOffset, t.TagBytes, len(args), strings.Join(args, " "))
}

// integrityLoadRequest builds the DM_TABLE_LOAD buffer for one integrity
// target: struct dm_ioctl, one struct dm_target_spec, and the parameter
// string NUL-terminated and padded to 8 bytes, as libdevmapper lays it out.
func integrityLoadRequest(name string, t IntegrityTable) ([]byte, error) {
	var req unix.DmIoctl
	if len(name) >= len(req.Name) || strings.IndexByte(name, 0) >= 0 {
		return nil, ErrNameTooLong
	}
	if t.Length == 0 {
		return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm-integrity table: zero length"}
	}
	params := t.Params()
	if strings.IndexByte(params, 0) >= 0 {
		return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm-integrity table: a NUL in the parameters"}
	}
	if len(params) > maxIntegrityParamLen {
		return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm-integrity table: parameter string too long"}
	}
	paramLen := (len(params) + 1 + 7) &^ 7
	next := unix.SizeofDmTargetSpec + paramLen
	total := unix.SizeofDmIoctl + next
	if next < 0 || next > maxDmIoctlData || total < 0 || total > maxDmIoctlData {
		return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm-integrity table: request too large"}
	}

	req.Version = [3]uint32{4, 0, 0}
	req.Data_size = uint32(total)
	req.Data_start = unix.SizeofDmIoctl
	req.Target_count = 1
	copy(req.Name[:len(req.Name)-1], name)

	spec := unix.DmTargetSpec{Sector_start: 0, Length: t.Length, Next: uint32(next)}
	copy(spec.Target_type[:len(spec.Target_type)-1], "integrity")

	var buf bytes.Buffer
	buf.Grow(total)
	if err := binary.Write(&buf, binary.NativeEndian, &req); err != nil {
		return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm-integrity table: marshal dm_ioctl", Err: err}
	}
	if err := binary.Write(&buf, binary.NativeEndian, &spec); err != nil {
		return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm-integrity table: marshal dm_target_spec", Err: err}
	}
	buf.WriteString(params)
	out := make([]byte, total)
	copy(out, buf.Bytes())
	return out, nil
}

// maxIntegrityParamLen caps the dm-integrity parameter string. A real table
// line is well under a hundred bytes; anything near this is a caller defect.
const maxIntegrityParamLen = 4096

// maxDmIoctlData caps a DM_TABLE_LOAD request (struct dm_ioctl, one
// dm_target_spec and the parameter string), well inside the uint32
// Data_size and Next fields.
const maxDmIoctlData = 1 << 20

// LoadIntegrityTable loads a dm-integrity table into the inactive slot of
// the created, table-less device name (DM_TABLE_LOAD). The vendored
// devmapper package has no integrity table and its Table methods are
// unexported, so the ioctl is issued here the way CreateTarget issues
// DM_DEV_CREATE; the device is then resumed like any other.
func LoadIntegrityTable(name string, t IntegrityTable) error {
	buf, err := integrityLoadRequest(name, t)
	if err != nil {
		return err
	}
	return controlIoctl(unix.DM_TABLE_LOAD, "DM_TABLE_LOAD", buf)
}

// CryptTarget is one dm-crypt target of a table loaded by device number.
// Its key is a keyring reference only (KeyID, as ":32:logon:desc"): this
// package never formats key bytes into a table. Start, Length and
// BackendOffset are in bytes, whole 512-byte sectors; IVOffset is the IV
// offset in 512-byte sectors.
type CryptTarget struct {
	Start, Length uint64
	BackendDevice string
	BackendOffset uint64
	Cipher        string
	KeyID         string
	IVOffset      uint64
	SectorSize    uint64
	Flags         []string
}

// Spec is the target's dm-crypt parameter string, as
// devmapper.CryptTable.buildSpec formats it: cipher, key, IV offset,
// device, device sector, the number of optional parameters and the
// parameters, sector_size last when it is not 512. The kernel splits the
// string at white space, so an empty field, or one that holds white space, is
// refused with errs.ErrInvalidArgument: it would shift the fields after it.
func (c CryptTarget) Spec() (string, error) {
	if !strings.HasPrefix(c.KeyID, ":") {
		return "", &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm-crypt table: the key must be a keyring reference"}
	}
	if c.Length == 0 || c.Start%512 != 0 || c.Length%512 != 0 || c.BackendOffset%512 != 0 {
		return "", &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm-crypt table: a target that is not whole 512-byte sectors"}
	}
	flags := append([]string{}, c.Flags...)
	if c.SectorSize != 0 && c.SectorSize != 512 {
		flags = append(flags, "sector_size:"+strconv.FormatUint(c.SectorSize, 10))
	}
	args := []string{c.Cipher, c.KeyID, strconv.FormatUint(c.IVOffset, 10), c.BackendDevice,
		strconv.FormatUint(c.BackendOffset/512, 10), strconv.Itoa(len(flags))}
	args = append(args, flags...)
	for i, arg := range args {
		if arg == "" || hasTableSpace(arg) {
			return "", &errs.Error{Kind: errs.ErrInvalidArgument, Detail: fmt.Sprintf("dm-crypt table: field %d is empty or holds white space", i+1)}
		}
	}
	spec := strings.Join(args, " ")
	if strings.IndexByte(spec, 0) >= 0 {
		return "", &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm-crypt table: a NUL in the parameters"}
	}
	return spec, nil
}

// hasTableSpace reports whether s holds a byte the kernel's isspace accepts,
// which is where dm_split_args ends a table field: the ASCII white space and
// 0xa0.
func hasTableSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if b := s[i]; b == ' ' || (b >= '\t' && b <= '\r') || b == 0xa0 {
			return true
		}
	}
	return false
}

// udevPrimarySource is DM_UDEV_PRIMARY_SOURCE_FLAG in the event_nr field,
// as libdevmapper (and devmapper.Resume) set it on a resume.
const udevPrimarySource = 0x0040 << 16

// devRequest is a dm_ioctl addressed by device number alone: name and UUID
// stay empty, so the kernel looks the device up by devNo (dm-ioctl's
// find_device), and a rename or a new mapping under the old name cannot
// redirect the call. targets are the table's (type "crypt") for a load.
func devRequest(devNo uint64, flags, eventNr uint32, targets []CryptTarget) ([]byte, error) {
	if devNo == 0 {
		return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm ioctl: no device number"}
	}
	specs := make([]string, len(targets))
	total := unix.SizeofDmIoctl
	for i, t := range targets {
		spec, err := t.Spec()
		if err != nil {
			return nil, err
		}
		specs[i] = spec
		total += unix.SizeofDmTargetSpec + (len(spec)+1+7)&^7
		if total > maxDmIoctlData {
			return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm-crypt table: request too large"}
		}
	}
	var req unix.DmIoctl
	req.Version = [3]uint32{4, 0, 0}
	req.Data_size = uint32(total)
	req.Data_start = unix.SizeofDmIoctl
	count := len(targets)
	if count < 0 || count > maxDmIoctlData {
		return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm-crypt table: request too large"}
	}
	req.Target_count = uint32(count)
	req.Flags = flags
	req.Event_nr = eventNr
	req.Dev = devNo
	var buf bytes.Buffer
	buf.Grow(total)
	if err := binary.Write(&buf, binary.NativeEndian, &req); err != nil {
		return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm ioctl: marshal dm_ioctl", Err: err}
	}
	for i, t := range targets {
		next := unix.SizeofDmTargetSpec + (len(specs[i])+1+7)&^7
		if next < 0 || next > maxDmIoctlData {
			return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm-crypt table: request too large"}
		}
		spec := unix.DmTargetSpec{Sector_start: t.Start / 512, Length: t.Length / 512, Next: uint32(next)}
		copy(spec.Target_type[:len(spec.Target_type)-1], "crypt")
		if err := binary.Write(&buf, binary.NativeEndian, &spec); err != nil {
			return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm ioctl: marshal dm_target_spec", Err: err}
		}
		buf.WriteString(specs[i])
		buf.Write(make([]byte, next-unix.SizeofDmTargetSpec-len(specs[i])))
	}
	out := make([]byte, total)
	copy(out, buf.Bytes())
	return out, nil
}

// SuspendDevice suspends the mapping whose device number is devNo; the
// kernel flushes the I/O in flight first.
func SuspendDevice(devNo uint64) error {
	buf, err := devRequest(devNo, unix.DM_SUSPEND_FLAG, 0, nil)
	if err != nil {
		return err
	}
	return controlIoctl(unix.DM_DEV_SUSPEND, "DM_DEV_SUSPEND", buf)
}

// ClearTableDevice discards the table pending in the inactive slot of the
// mapping devNo (DM_TABLE_CLEAR), addressed by device number alone. The
// live table and the suspension are left as they are.
func ClearTableDevice(devNo uint64) error {
	buf, err := devRequest(devNo, 0, 0, nil)
	if err != nil {
		return err
	}
	return controlIoctl(unix.DM_TABLE_CLEAR, "DM_TABLE_CLEAR", buf)
}

// ResumeDevice resumes the mapping whose device number is devNo, making its
// inactive table live when one is loaded.
func ResumeDevice(devNo uint64) error {
	buf, err := devRequest(devNo, 0, udevPrimarySource, nil)
	if err != nil {
		return err
	}
	return controlIoctl(unix.DM_DEV_SUSPEND, "DM_DEV_SUSPEND", buf)
}

// LoadCryptTable loads targets as the inactive table of the mapping whose
// device number is devNo, read-write.
func LoadCryptTable(devNo uint64, targets ...CryptTarget) error {
	if len(targets) == 0 {
		return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm-crypt table: no target"}
	}
	buf, err := devRequest(devNo, 0, 0, targets)
	if err != nil {
		return err
	}
	return controlIoctl(unix.DM_TABLE_LOAD, "DM_TABLE_LOAD", buf)
}

// tableStatusInitialSize is the first reply buffer TableDevices offers the
// kernel; a table that does not fit doubles it, up to maxDmIoctlData.
const tableStatusInitialSize = 16 << 10

// LiveTarget is one dm-crypt target of a live table, without its key or
// cipher: its logical extent and the extent of the backing device it maps.
type LiveTarget struct {
	// Start and Length are the target's logical extent in 512-byte sectors.
	Start, Length uint64
	// Device is the backing device ("major:minor").
	Device string
	// Offset is the target's start on Device, in 512-byte sectors.
	Offset uint64
	// Cipher is the dm-crypt cipher specification and IVOffset the IV
	// offset in 512-byte sectors; Options are the optional parameters
	// (allow_discards, sector_size:4096, ...).
	Cipher   string
	IVOffset uint64
	Options  []string
	// KeyRef is the key field when it names a kernel keyring key
	// (":<size>:<type>:<description>"), which holds no key material; a
	// key given inline is never copied, and leaves KeyRef empty.
	KeyRef string
}

// LiveTable is what ReadLiveTable keeps of a mapping's live table: no
// parameter string, only each target's extent and backing device, the mapped
// length and the access mode.
type LiveTable struct {
	// Devices is the backing device ("major:minor") of every target, in
	// table order.
	Devices []string
	// Targets is every target, in table order.
	Targets []LiveTarget
	// Sectors is the table's total length in 512-byte sectors. The targets
	// are contiguous from sector 0, so it is also the mapped device's size.
	Sectors uint64
	// ReadOnly reports a live table loaded read-only (DM_READONLY_FLAG).
	ReadOnly bool
}

// ReadLiveTable returns the backing device ("major:minor") of every target in
// the live table of the mapping name, in table order, and the table's total
// length. It issues DM_TABLE_STATUS with DM_STATUS_TABLE_FLAG; the reply
// carries each target's full parameter string, which for dm-crypt may hold
// the volume key, so the reply buffer is zeroed before return and only the
// device field is kept. Every target must be a dm-crypt target.
func ReadLiveTable(name string) (LiveTable, error) {
	for size := tableStatusInitialSize; size <= maxDmIoctlData; size *= 2 {
		table, full, err := liveTableOnce(name, size)
		if err != nil || !full {
			return table, err
		}
	}
	return LiveTable{}, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm table status: table too large"}
}

// ReadInactiveTable is ReadLiveTable for the table loaded in the mapping's
// inactive slot (DM_QUERY_INACTIVE_TABLE_FLAG): the one a resume would
// activate. A mapping with no pending table reports no targets.
func ReadInactiveTable(name string) (LiveTable, error) {
	for size := tableStatusInitialSize; size <= maxDmIoctlData; size *= 2 {
		table, full, err := tableOnce(name, size, unix.DM_QUERY_INACTIVE_TABLE_FLAG)
		if err != nil || !full {
			return table, err
		}
	}
	return LiveTable{}, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm table status: table too large"}
}

// Holders returns the kernel names of the devices stacked on the block
// device major:minor (the entries of /sys/dev/block/<major>:<minor>/holders),
// for example "dm-3" for a device-mapper device built on it.
func Holders(major, minor uint32) ([]string, error) {
	return holdersIn("/sys/dev/block", major, minor)
}

// holdersIn is Holders under the sysfs block directory root.
func holdersIn(root string, major, minor uint32) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(root, fmt.Sprintf("%d:%d", major, minor), "holders"))
	if err != nil {
		return nil, &errs.Error{Kind: errs.ErrIO, Detail: fmt.Sprintf("list the holders of device %d:%d", major, minor), Err: err}
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}

// liveTableOnce issues one DM_TABLE_STATUS with a reply buffer of size
// bytes; full reports a reply the kernel truncated.
func liveTableOnce(name string, size int) (table LiveTable, full bool, err error) {
	return tableOnce(name, size, 0)
}

// tableOnce is liveTableOnce with extra request flags:
// DM_QUERY_INACTIVE_TABLE_FLAG reads the table pending in the inactive slot.
func tableOnce(name string, size int, extra uint32) (table LiveTable, full bool, err error) {
	req, err := tableStatusRequestFlags(name, size, extra)
	if err != nil {
		return LiveTable{}, false, err
	}
	// The reply may carry an inline volume key: it lands in locked memory
	// that is left out of core dumps, and is zeroed before it is unmapped.
	buf, release, err := protectedBuffer(size)
	if err != nil {
		return LiveTable{}, false, err
	}
	defer release()
	copy(buf, req)
	if err := controlIoctl(unix.DM_TABLE_STATUS, "DM_TABLE_STATUS", buf); err != nil {
		return LiveTable{}, false, err
	}
	return parseLiveTable(buf)
}

// protectedBuffer maps size bytes of anonymous memory, locked so it is
// never swapped, marked MADV_DONTDUMP so no core dump holds it and
// MADV_DONTFORK so no child forked while it holds a reply inherits a copy
// (outside the parent's lock, beyond the reach of its wipe). Every advice
// is applied before the buffer is returned, so before any ioctl fills it.
// release zeroes and unmaps it.
func protectedBuffer(size int) (buf []byte, release func(), err error) {
	buf, err = unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return nil, nil, &errs.Error{Kind: errs.ErrIO, Detail: "dm table status: map the reply buffer", Err: err}
	}
	unmap := func() { _ = unix.Munmap(buf) }
	if err := unix.Madvise(buf, unix.MADV_DONTDUMP); err != nil {
		unmap()
		return nil, nil, &errs.Error{Kind: errs.ErrIO, Detail: "dm table status: keep the reply buffer out of core dumps", Err: err}
	}
	if err := unix.Madvise(buf, unix.MADV_DONTFORK); err != nil {
		unmap()
		return nil, nil, &errs.Error{Kind: errs.ErrIO, Detail: "dm table status: keep the reply buffer out of forked children", Err: err}
	}
	if err := unix.Mlock(buf); err != nil {
		unmap()
		return nil, nil, &errs.Error{Kind: errs.ErrIO, Detail: "dm table status: lock the reply buffer", Err: err}
	}
	return buf, func() {
		clear(buf)
		_ = unix.Munlock(buf)
		unmap()
	}, nil
}

// tableStatusRequest builds a DM_TABLE_STATUS request for the table (not the
// status) of name, with a reply area making the buffer size bytes long.
func tableStatusRequest(name string, size int) ([]byte, error) {
	return tableStatusRequestFlags(name, size, 0)
}

// tableStatusRequestFlags is tableStatusRequest with extra request flags.
func tableStatusRequestFlags(name string, size int, extra uint32) ([]byte, error) {
	var req unix.DmIoctl
	if len(name) >= len(req.Name) || strings.IndexByte(name, 0) >= 0 {
		return nil, ErrNameTooLong
	}
	if size < unix.SizeofDmIoctl || size > maxDmIoctlData {
		return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm table status: bad reply size"}
	}
	req.Version = [3]uint32{4, 0, 0}
	req.Data_size = uint32(size)
	req.Data_start = unix.SizeofDmIoctl
	// The table reply can hold an inline volume key: DM_SECURE_DATA_FLAG
	// has the kernel wipe its ioctl buffer, as protectedBuffer wipes ours.
	req.Flags = unix.DM_STATUS_TABLE_FLAG | unix.DM_SECURE_DATA_FLAG | extra
	copy(req.Name[:len(req.Name)-1], name)
	var hdr bytes.Buffer
	if err := binary.Write(&hdr, binary.NativeEndian, &req); err != nil {
		return nil, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm table status: marshal dm_ioctl", Err: err}
	}
	out := make([]byte, size)
	copy(out, hdr.Bytes())
	return out, nil
}

// parseLiveTable reads a DM_TABLE_STATUS reply and returns the backing
// device field of each target and the table's total length. It never copies a parameter string out of
// reply: only the fourth field of a dm-crypt table line ("cipher key
// iv_offset device offset ...") is returned, after it is checked to be a
// "major:minor" pair. full reports a reply the kernel marked truncated. Targets that are not
// contiguous from sector 0 are refused.
func parseLiveTable(reply []byte) (table LiveTable, full bool, err error) {
	bad := func(detail string) (LiveTable, bool, error) {
		return LiveTable{}, false, &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "dm table status: " + detail}
	}
	var hdr unix.DmIoctl
	if len(reply) < unix.SizeofDmIoctl {
		return bad("short reply")
	}
	if err := binary.Read(bytes.NewReader(reply[:unix.SizeofDmIoctl]), binary.NativeEndian, &hdr); err != nil {
		return bad("unmarshal dm_ioctl")
	}
	if hdr.Flags&unix.DM_BUFFER_FULL_FLAG != 0 {
		return LiveTable{}, true, nil
	}
	table.ReadOnly = hdr.Flags&unix.DM_READONLY_FLAG != 0
	start, end := int(hdr.Data_start), int(hdr.Data_size)
	if start < unix.SizeofDmIoctl || end > len(reply) || start > end {
		return bad("reply bounds out of range")
	}
	data := reply[start:end]
	off := 0
	for i := uint32(0); i < hdr.Target_count; i++ {
		if off < 0 || off+unix.SizeofDmTargetSpec > len(data) {
			return bad("target past the reply")
		}
		var spec unix.DmTargetSpec
		if err := binary.Read(bytes.NewReader(data[off:off+unix.SizeofDmTargetSpec]), binary.NativeEndian, &spec); err != nil {
			return bad("unmarshal dm_target_spec")
		}
		params := data[off+unix.SizeofDmTargetSpec:]
		if n := bytes.IndexByte(params, 0); n >= 0 {
			params = params[:n]
		} else {
			return bad("unterminated target parameters")
		}
		typ := spec.Target_type[:]
		if n := bytes.IndexByte(typ, 0); n >= 0 {
			typ = typ[:n]
		}
		if string(typ) != "crypt" {
			return bad(fmt.Sprintf("target %d is a %q target, not dm-crypt", i, typ))
		}
		tg, ok := cryptTableFields(params)
		if !ok {
			return bad(fmt.Sprintf("target %d is not a dm-crypt table line with a major:minor backing device", i))
		}
		if spec.Sector_start != table.Sectors {
			return bad(fmt.Sprintf("target %d starts at sector %d, not where the table so far ends (%d)", i, spec.Sector_start, table.Sectors))
		}
		if spec.Length > math.MaxUint64-table.Sectors {
			return bad("table length overflows")
		}
		tg.Start, tg.Length = spec.Sector_start, spec.Length
		table.Targets = append(table.Targets, tg)
		table.Sectors += spec.Length
		table.Devices = append(table.Devices, tg.Device)
		next := int(spec.Next)
		if i+1 < hdr.Target_count && next <= off {
			return bad("target offsets do not advance")
		}
		off = next
	}
	return table, false, nil
}

// cryptTableFields reads a dm-crypt table line ("cipher key iv_offset
// device offset [#opt opt...]"): the cipher, the IV offset, the device field
// when it is a "major:minor" pair, the offset in 512-byte sectors and the
// optional parameters. It copies the key field only when it is a keyring
// reference, never an inline key.
func cryptTableFields(params []byte) (LiveTarget, bool) {
	fields := bytes.Fields(params)
	if len(fields) < 5 {
		return LiveTarget{}, false
	}
	dev := fields[3]
	colon := bytes.IndexByte(dev, ':')
	if colon <= 0 || colon == len(dev)-1 {
		return LiveTarget{}, false
	}
	for j, c := range dev {
		if j != colon && (c < '0' || c > '9') {
			return LiveTarget{}, false
		}
	}
	offset, err := strconv.ParseUint(string(fields[4]), 10, 64)
	if err != nil {
		return LiveTarget{}, false
	}
	iv, err := strconv.ParseUint(string(fields[2]), 10, 64)
	if err != nil {
		return LiveTarget{}, false
	}
	tg := LiveTarget{Device: string(dev), Offset: offset, Cipher: string(fields[0]), IVOffset: iv}
	if key := fields[1]; len(key) > 1 && key[0] == ':' {
		tg.KeyRef = string(key)
	}
	if len(fields) > 5 {
		n, err := strconv.Atoi(string(fields[5]))
		if err != nil || n < 0 || n != len(fields)-6 {
			return LiveTarget{}, false
		}
		for _, f := range fields[6:] {
			tg.Options = append(tg.Options, string(f))
		}
	}
	return tg, true
}
