// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package dm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/internal/errs"
)

type replyTarget struct {
	typ    string
	params string
}

// tableReply builds a DM_TABLE_STATUS reply as the kernel lays it out: each
// dm_target_spec's next is the offset, from the data area, of the next one.
func tableReply(t *testing.T, flags uint32, targets ...replyTarget) []byte {
	t.Helper()
	var data bytes.Buffer
	for i, tg := range targets {
		start := data.Len()
		paramLen := (len(tg.params) + 1 + 7) &^ 7
		spec := unix.DmTargetSpec{Sector_start: uint64(i) * 8, Length: 8, Next: uint32(start + unix.SizeofDmTargetSpec + paramLen)}
		copy(spec.Target_type[:], tg.typ)
		if err := binary.Write(&data, binary.NativeEndian, &spec); err != nil {
			t.Fatal(err)
		}
		data.WriteString(tg.params)
		data.Write(make([]byte, paramLen-len(tg.params)))
	}
	hdr := unix.DmIoctl{Version: [3]uint32{4, 0, 0}, Data_start: unix.SizeofDmIoctl,
		Data_size: uint32(unix.SizeofDmIoctl + data.Len()), Target_count: uint32(len(targets)), Flags: flags}
	var out bytes.Buffer
	if err := binary.Write(&out, binary.NativeEndian, &hdr); err != nil {
		t.Fatal(err)
	}
	out.Write(data.Bytes())
	return out.Bytes()
}

// tableCipherField stands in for the hex key field of a crypt table line,
// built at run time so the source carries no key-shaped literal.
var tableCipherField = strings.Repeat("ab", 32)

func TestParseTableDevicesReturnsOnlyEachBackingDevice(t *testing.T) {
	reply := tableReply(t, 0,
		replyTarget{"crypt", "aes-xts-plain64 " + tableCipherField + " 0 7:3 32768 1 allow_discards"},
		replyTarget{"crypt", "aes-xts-plain64 :64:logon:cryptsetup:x 0 259:12 40960"},
	)
	table, full, err := parseLiveTable(reply)
	if err != nil || full {
		t.Fatalf("parseLiveTable = %v, %v, %v", table, full, err)
	}
	if table.Sectors != 16 {
		t.Fatalf("sectors = %d, want 16 (two 8-sector targets)", table.Sectors)
	}
	devs := table.Devices
	if len(devs) != 2 || devs[0] != "7:3" || devs[1] != "259:12" {
		t.Fatalf("devices = %q, want [7:3 259:12]", devs)
	}
	for _, d := range devs {
		if strings.Contains(d, tableCipherField) {
			t.Fatal("a device field carries the key")
		}
	}
}

// TestParseLiveTableReturnsTheCryptParameters: each target's cipher, IV
// offset and optional parameters come back, so a caller can refuse a live
// table its reload would not reproduce; a bad option count is refused.
func TestParseLiveTableReturnsTheCryptParameters(t *testing.T) {
	table, _, err := parseLiveTable(tableReply(t, 0,
		replyTarget{"crypt", "aes-xts-plain64 " + tableCipherField + " 2048 7:3 32768 2 allow_discards sector_size:4096"},
		replyTarget{"crypt", "aes-cbc-essiv:sha256 " + tableCipherField + " 7 7:3 40960"},
	))
	if err != nil {
		t.Fatalf("parseLiveTable: %v", err)
	}
	a, b := table.Targets[0], table.Targets[1]
	if a.Cipher != "aes-xts-plain64" || a.IVOffset != 2048 || strings.Join(a.Options, ",") != "allow_discards,sector_size:4096" {
		t.Fatalf("target 0 = %+v", a)
	}
	if b.Cipher != "aes-cbc-essiv:sha256" || b.IVOffset != 7 || len(b.Options) != 0 {
		t.Fatalf("target 1 = %+v", b)
	}
	for _, tg := range table.Targets {
		if strings.Contains(fmt.Sprint(tg), tableCipherField) {
			t.Fatal("a parsed target carries the key")
		}
	}
	for _, line := range []string{"c k 0 7:3 0 2 allow_discards", "c k 0 7:3 0 x", "c k nan 7:3 0"} {
		if _, _, err := parseLiveTable(tableReply(t, 0, replyTarget{"crypt", line})); !errors.Is(err, errs.ErrInvalidArgument) {
			t.Errorf("parseLiveTable(%q) = %v, want ErrInvalidArgument", line, err)
		}
	}
}

// TestParseLiveTableKeepsOnlyAKeyringReference: a key field naming a
// keyring key comes back as KeyRef, so a caller can tell its own pending
// table from another manager's; an inline key is never copied.
func TestParseLiveTableKeepsOnlyAKeyringReference(t *testing.T) {
	table, _, err := parseLiveTable(tableReply(t, 0,
		replyTarget{"crypt", "aes-xts-plain64 :64:logon:luks2:abc 0 7:3 0"},
		replyTarget{"crypt", "aes-xts-plain64 " + tableCipherField + " 0 7:3 8"},
		replyTarget{"crypt", "aes-xts-plain64 : 0 7:3 16"},
	))
	if err != nil {
		t.Fatalf("parseLiveTable: %v", err)
	}
	if got := table.Targets[0].KeyRef; got != ":64:logon:luks2:abc" {
		t.Fatalf("keyring target KeyRef = %q", got)
	}
	for _, tg := range table.Targets[1:] {
		if tg.KeyRef != "" {
			t.Fatalf("an inline or empty key field left KeyRef %q", tg.KeyRef)
		}
	}
}

func TestParseTableDevicesReportsATruncatedReply(t *testing.T) {
	devs, full, err := parseLiveTable(tableReply(t, unix.DM_BUFFER_FULL_FLAG))
	if err != nil || !full || devs.Devices != nil || devs.Sectors != 0 {
		t.Fatalf("parseLiveTable of a full buffer = %v, %v, %v; want full", devs, full, err)
	}
}

func TestParseTableDevicesEmptyTable(t *testing.T) {
	devs, full, err := parseLiveTable(tableReply(t, 0))
	if err != nil || full || len(devs.Devices) != 0 || devs.Sectors != 0 {
		t.Fatalf("parseLiveTable of an empty table = %v, %v, %v", devs, full, err)
	}
}

func TestParseTableDevicesRefusals(t *testing.T) {
	good := tableReply(t, 0, replyTarget{"crypt", "c " + tableCipherField + " 0 7:3 0"})
	unterminated := append([]byte(nil), good...)
	for i := unix.SizeofDmIoctl + unix.SizeofDmTargetSpec; i < len(unterminated); i++ {
		unterminated[i] = 'x'
	}
	pastEnd := append([]byte(nil), good...)
	binary.NativeEndian.PutUint32(pastEnd[20:], 2) // target_count 2, only one present
	bounds := append([]byte(nil), good...)
	binary.NativeEndian.PutUint32(bounds[12:], uint32(len(good)+8)) // data_size past the buffer
	cases := map[string][]byte{
		"short":                 make([]byte, 16),
		"bounds":                bounds,
		"linear target":         tableReply(t, 0, replyTarget{"linear", "7:3 0"}),
		"no device":             tableReply(t, 0, replyTarget{"crypt", "c k 0"}),
		"path device":           tableReply(t, 0, replyTarget{"crypt", "c k 0 /dev/loop3 0"}),
		"device without minor":  tableReply(t, 0, replyTarget{"crypt", "c k 0 7: 0"}),
		"device without major":  tableReply(t, 0, replyTarget{"crypt", "c k 0 :3 0"}),
		"unterminated params":   unterminated,
		"target past the reply": pastEnd,
	}
	for name, reply := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := parseLiveTable(reply); !errors.Is(err, errs.ErrInvalidArgument) {
				t.Fatalf("parseLiveTable = %v, want ErrInvalidArgument", err)
			}
		})
	}
}

func TestParseTableDevicesRefusesOffsetsThatDoNotAdvance(t *testing.T) {
	reply := tableReply(t, 0,
		replyTarget{"crypt", "c k 0 7:3 0"},
		replyTarget{"crypt", "c k 0 7:3 0"},
	)
	binary.NativeEndian.PutUint32(reply[unix.SizeofDmIoctl+20:], 0) // first next = 0
	if _, _, err := parseLiveTable(reply); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("parseLiveTable = %v, want ErrInvalidArgument", err)
	}
}

// TestParseLiveTableRefusesAGapOrOverlap: the total length is the mapped
// device's size only when the targets are contiguous from sector 0.
func TestParseLiveTableRefusesAGapOrOverlap(t *testing.T) {
	for name, start := range map[string]uint64{"a gap": 9, "an overlap": 4, "first not at 0": 1} {
		t.Run(name, func(t *testing.T) {
			reply := tableReply(t, 0,
				replyTarget{"crypt", "c k 0 7:3 0"},
				replyTarget{"crypt", "c k 0 7:3 8"},
			)
			at := unix.SizeofDmIoctl // first target's sector_start
			if name != "first not at 0" {
				at += int(binary.NativeEndian.Uint32(reply[unix.SizeofDmIoctl+20:])) // second target
			}
			binary.NativeEndian.PutUint64(reply[at:], start)
			if _, _, err := parseLiveTable(reply); !errors.Is(err, errs.ErrInvalidArgument) {
				t.Fatalf("parseLiveTable = %v, want ErrInvalidArgument", err)
			}
		})
	}
}

func TestHoldersListsTheStackedDevices(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "7:3", "holders")
	if err := os.MkdirAll(filepath.Join(dir, "dm-4"), 0o750); err != nil {
		t.Fatal(err)
	}
	got, err := holdersIn(root, 7, 3)
	if err != nil || len(got) != 1 || got[0] != "dm-4" {
		t.Fatalf("holdersIn = %q, %v; want [dm-4]", got, err)
	}
	if _, err := holdersIn(root, 7, 9); !errors.Is(err, errs.ErrIO) {
		t.Fatalf("holdersIn of an absent device = %v, want ErrIO", err)
	}
}

func TestTableStatusRequestLayout(t *testing.T) {
	buf, err := tableStatusRequest("vol", 4096)
	if err != nil {
		t.Fatalf("tableStatusRequest: %v", err)
	}
	ne := binary.NativeEndian
	if len(buf) != 4096 || ne.Uint32(buf[12:]) != 4096 || ne.Uint32(buf[16:]) != unix.SizeofDmIoctl {
		t.Fatalf("request size/data_start wrong: len %d", len(buf))
	}
	if ne.Uint32(buf[28:])&unix.DM_STATUS_TABLE_FLAG == 0 {
		t.Fatal("request lacks DM_STATUS_TABLE_FLAG")
	}
	if ne.Uint32(buf[28:])&unix.DM_SECURE_DATA_FLAG == 0 {
		t.Fatal("request lacks DM_SECURE_DATA_FLAG: the kernel would not wipe a reply holding a volume key")
	}
	if string(buf[48:52]) != "vol\x00" {
		t.Fatalf("name = %q", buf[48:52])
	}
	if _, err := tableStatusRequest(strings.Repeat("n", 128), 4096); !errors.Is(err, ErrNameTooLong) {
		t.Errorf("a 128-byte name = %v, want ErrNameTooLong", err)
	}
	if _, err := tableStatusRequest("vol", 8); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Errorf("a short reply size = %v, want ErrInvalidArgument", err)
	}
	if _, err := tableStatusRequest("vol", maxDmIoctlData+1); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Errorf("an oversized reply = %v, want ErrInvalidArgument", err)
	}
}

// TestInactiveTableStatusRequest: the request reading a pending table sets
// DM_QUERY_INACTIVE_TABLE_FLAG on top of the live-table flags, and the
// live-table request never does.
func TestInactiveTableStatusRequest(t *testing.T) {
	ne := binary.NativeEndian
	buf, err := tableStatusRequestFlags("vol", 4096, unix.DM_QUERY_INACTIVE_TABLE_FLAG)
	if err != nil {
		t.Fatalf("tableStatusRequestFlags: %v", err)
	}
	want := uint32(unix.DM_STATUS_TABLE_FLAG | unix.DM_SECURE_DATA_FLAG | unix.DM_QUERY_INACTIVE_TABLE_FLAG)
	if got := ne.Uint32(buf[28:]); got&want != want {
		t.Fatalf("inactive table request flags = %#x, want %#x set", got, want)
	}
	live, err := tableStatusRequest("vol", 4096)
	if err != nil {
		t.Fatal(err)
	}
	if ne.Uint32(live[28:])&unix.DM_QUERY_INACTIVE_TABLE_FLAG != 0 {
		t.Fatal("the live table request queries the inactive slot")
	}
}

func TestClearTableDeviceRefusesNoDevice(t *testing.T) {
	if err := ClearTableDevice(0); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("ClearTableDevice(0) = %v, want ErrInvalidArgument", err)
	}
}

func TestTableDevicesRefusesABadName(t *testing.T) {
	if _, err := ReadLiveTable(strings.Repeat("n", 128)); !errors.Is(err, ErrNameTooLong) {
		t.Fatalf("ReadLiveTable with an oversized name = %v, want ErrNameTooLong", err)
	}
}

// TestReadInactiveTableRefusesABadName covers the inactive-slot query the
// online rotation's resume uses: a name the dm ioctl cannot carry is refused
// before any request is built or issued.
func TestReadInactiveTableRefusesABadName(t *testing.T) {
	for _, name := range []string{strings.Repeat("n", 128), "a\x00b"} {
		if _, err := ReadInactiveTable(name); !errors.Is(err, ErrNameTooLong) {
			t.Fatalf("ReadInactiveTable(%q) = %v, want ErrNameTooLong", name, err)
		}
	}
}

// TestLoadIntegrityTableRefusesABadRequest checks that an invalid name or a
// zero-length table is refused before any ioctl is issued.
func TestLoadIntegrityTableRefusesABadRequest(t *testing.T) {
	if err := LoadIntegrityTable(strings.Repeat("n", 128), IntegrityTable{Length: 8}); !errors.Is(err, ErrNameTooLong) {
		t.Fatalf("LoadIntegrityTable with an oversized name = %v, want ErrNameTooLong", err)
	}
	if err := LoadIntegrityTable("x", IntegrityTable{}); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("LoadIntegrityTable with a zero length = %v, want ErrInvalidArgument", err)
	}
}

// TestProtectedBufferIsLockedAndReleased: the DM_TABLE_STATUS reply buffer
// is a locked, writable mapping of the asked size outside the Go heap, and
// release zeroes and unmaps it.
func TestProtectedBufferIsLockedAndReleased(t *testing.T) {
	buf, release, err := protectedBuffer(16 << 10)
	if err != nil {
		t.Fatalf("protectedBuffer: %v", err)
	}
	if len(buf) != 16<<10 {
		t.Fatalf("protectedBuffer length %d, want %d", len(buf), 16<<10)
	}
	for i := range buf {
		buf[i] = 0xa5
	}
	start := uintptr(unsafe.Pointer(&buf[0]))
	// The kernel's own record of the mapping, read before anything changes
	// it: lo is mlock, dd is MADV_DONTDUMP, dc is MADV_DONTFORK.
	flags, found := mappingVmFlags(t, start)
	if !found {
		t.Fatalf("no mapping at %#x in /proc/self/smaps", start)
	}
	for _, want := range []string{"lo", "dd", "dc"} {
		if !slices.Contains(flags, want) {
			t.Errorf("the reply buffer's VmFlags %v lack %q", flags, want)
		}
	}
	release()
	if _, found := mappingVmFlags(t, start); found {
		t.Fatalf("release left the mapping at %#x in place", start)
	}
}

// mappingVmFlags returns the VmFlags /proc/self/smaps reports for the
// mapping that starts at start, and whether there is one.
func mappingVmFlags(t *testing.T, start uintptr) ([]string, bool) {
	t.Helper()
	smaps, err := os.ReadFile("/proc/self/smaps")
	if err != nil {
		t.Skipf("no /proc/self/smaps: %v", err)
	}
	prefix := strconv.FormatUint(uint64(start), 16) + "-"
	in := false
	for _, line := range strings.Split(string(smaps), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && strings.Contains(fields[0], "-") && !strings.HasSuffix(fields[0], ":") {
			in = strings.HasPrefix(fields[0], prefix)
			continue
		}
		if in && strings.HasPrefix(line, "VmFlags:") {
			return strings.Fields(strings.TrimPrefix(line, "VmFlags:")), true
		}
	}
	return nil, false
}
