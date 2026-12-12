// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package dm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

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
	for _, tg := range targets {
		start := data.Len()
		paramLen := (len(tg.params) + 1 + 7) &^ 7
		spec := unix.DmTargetSpec{Length: 8, Next: uint32(start + unix.SizeofDmTargetSpec + paramLen)}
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
	devs, full, err := parseTableDevices(reply)
	if err != nil || full {
		t.Fatalf("parseTableDevices = %v, %v, %v", devs, full, err)
	}
	if len(devs) != 2 || devs[0] != "7:3" || devs[1] != "259:12" {
		t.Fatalf("devices = %q, want [7:3 259:12]", devs)
	}
	for _, d := range devs {
		if strings.Contains(d, tableCipherField) {
			t.Fatal("a device field carries the key")
		}
	}
}

func TestParseTableDevicesReportsATruncatedReply(t *testing.T) {
	devs, full, err := parseTableDevices(tableReply(t, unix.DM_BUFFER_FULL_FLAG))
	if err != nil || !full || devs != nil {
		t.Fatalf("parseTableDevices of a full buffer = %v, %v, %v; want full", devs, full, err)
	}
}

func TestParseTableDevicesEmptyTable(t *testing.T) {
	devs, full, err := parseTableDevices(tableReply(t, 0))
	if err != nil || full || len(devs) != 0 {
		t.Fatalf("parseTableDevices of an empty table = %v, %v, %v", devs, full, err)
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
			if _, _, err := parseTableDevices(reply); !errors.Is(err, errs.ErrInvalidArgument) {
				t.Fatalf("parseTableDevices = %v, want ErrInvalidArgument", err)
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
	if _, _, err := parseTableDevices(reply); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("parseTableDevices = %v, want ErrInvalidArgument", err)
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

func TestTableDevicesRefusesABadName(t *testing.T) {
	if _, err := TableDevices(strings.Repeat("n", 128)); !errors.Is(err, ErrNameTooLong) {
		t.Fatalf("TableDevices with an oversized name = %v, want ErrNameTooLong", err)
	}
}
