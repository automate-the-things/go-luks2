// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

// TestVolumeEraseIsACryptoErase holds (*Volume).Erase to the same property
// TestWipeHeaderOnlyIsACryptoErase holds Wipe(WipeOptions{HeaderOnly:
// true}) to (#246 D3): every header copy and the keyslot area -- the
// wrapped volume key -- end up all zero, so a copy of the header taken
// before the erase (a luksHeaderBackup, a snapshot) opens nothing.
func TestVolumeEraseIsACryptoErase(t *testing.T) {
	defer parallel(t)()

	path := formattedVolumeImage(t, "volume-erase.img", "", "")
	hdr, metadata, err := readHeaderForTest(path)
	if err != nil {
		t.Fatalf("ReadHeader failed: %v", err)
	}
	_, keyslotsEnd, err := keyslotsAreaBounds(hdr, metadata)
	if err != nil {
		t.Fatalf("keyslotsAreaBounds failed: %v", err)
	}

	v, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = v.Close() }()

	if err := v.Erase(context.Background()); err != nil {
		t.Fatalf("Erase failed: %v", err)
	}

	region := readImageAt(t, path, 0, int(keyslotsEnd))
	if !bytes.Equal(region, make([]byte, len(region))) {
		t.Fatal("the header copies and keyslots area are not all zero after Erase")
	}

	if _, err := v.Header(context.Background()); err == nil {
		t.Fatal("Header succeeded after Erase, want the zeroed header to be refused")
	}
}

// TestVolumeEraseLeavesTheDataSegment: nothing at or past the data segment is touched.
func TestVolumeEraseLeavesTheDataSegment(t *testing.T) {
	defer parallel(t)()

	path := formattedVolumeImage(t, "volume-erase-data.img", "", "")
	_, metadata, err := readHeaderForTest(path)
	if err != nil {
		t.Fatalf("ReadHeader failed: %v", err)
	}
	dataOffset := firstDataOffset(metadata)
	payload := bytes.Repeat([]byte("payload!"), 512)
	writeImageAt(t, path, dataOffset, payload)

	v, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = v.Close() }()
	if err := v.Erase(context.Background()); err != nil {
		t.Fatalf("Erase failed: %v", err)
	}

	if !bytes.Equal(readImageAt(t, path, dataOffset, len(payload)), payload) {
		t.Fatal("Erase reached the data segment")
	}
}

// TestHeaderOnlyWipeNeverReachesTheDataSegment: a header-only wipe zeroes
// every keyslot area the header lists, but never at or past the start of the
// data segment, even when a listed area claims to lie inside it.
func TestHeaderOnlyWipeNeverReachesTheDataSegment(t *testing.T) {
	defer parallel(t)()

	device, target, _ := confinementFixture(t, func(data int64) int64 { return data + 4096 }, "reencrypt")
	hdr, metadata, err := readHeaderForTest(device)
	if err != nil {
		t.Fatalf("ReadHeader failed: %v", err)
	}
	_, keyslotsEnd, err := keyslotsAreaBounds(hdr, metadata)
	if err != nil {
		t.Fatalf("keyslotsAreaBounds failed: %v", err)
	}
	dataOffset, err := parseSize(metadata.Segments["0"].Offset)
	if err != nil {
		t.Fatalf("segment offset: %v", err)
	}
	// The header is gone after the wipe, so the data segment is read by
	// the offset taken here rather than through dataAreaDigest.
	const payload = 64 << 10
	data := readImageAt(t, device, dataOffset, payload)

	f, err := os.OpenFile(device, os.O_RDWR, 0) // #nosec G304 -- under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for _, r := range wipeHeaderPlan(f) {
		if r.offset+r.size > dataOffset {
			t.Fatalf("the plan zeroes %d+%d, past the data segment's start", r.offset, r.size)
		}
	}
	if err := wipeHeaders(context.Background(), f); err != nil {
		t.Fatalf("wipeHeaders failed: %v", err)
	}

	if target <= dataOffset {
		t.Fatalf("precondition: the listed area at %d is not inside the data segment at %d", target, dataOffset)
	}
	if !bytes.Equal(readImageAt(t, device, dataOffset, payload), data) {
		t.Fatal("a header-only wipe changed the data segment")
	}
	if region := readImageAt(t, device, 0, int(keyslotsEnd)); !bytes.Equal(region, make([]byte, len(region))) {
		t.Fatal("the header copies and keyslots area are not all zero after the wipe")
	}
}

func TestVolumeEraseOnAClosedVolumeFailsWithErrClosed(t *testing.T) {
	path := formattedVolumeImage(t, "volume-erase-closed.img", "", "")
	v, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if err := v.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	if err := v.Erase(context.Background()); !errors.Is(err, ErrClosed) {
		t.Errorf("Erase on a closed Volume = %v, want ErrClosed", err)
	}
}

func TestVolumeEraseOnAReadOnlyVolumeFailsWithErrReadOnly(t *testing.T) {
	defer parallel(t)()

	path := formattedVolumeImage(t, "volume-erase-readonly.img", "", "")
	before := readAreaBytes(t, path, 0, goldenPrefixBytes)

	v, err := Open(context.Background(), path, withTestSys(testVolumeSys()), WithReadOnly())
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = v.Close() }()

	if err := v.Erase(context.Background()); !errors.Is(err, ErrReadOnly) {
		t.Errorf("Erase on a read-only Volume = %v, want ErrReadOnly", err)
	}
	if !bytes.Equal(before, readAreaBytes(t, path, 0, goldenPrefixBytes)) {
		t.Fatal("Erase on a read-only Volume wrote to the device")
	}
}


// eraseClaimOpening returns a volumeSys whose exclusive claim (the O_EXCL
// open of the locked descriptor's /proc/self/fd entry) is answered by
// reopen instead; every other open goes to os.OpenFile unchanged.
func eraseClaimOpening(reopen func(name string) (*os.File, error)) volumeSys {
	sys := testVolumeSys()
	sys.openFile = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if strings.HasPrefix(name, "/proc/self/fd/") && flag&os.O_EXCL != 0 {
			return reopen(name)
		}
		return os.OpenFile(name, flag, perm) // #nosec G304 -- test images under t.TempDir()
	}
	return sys
}

// TestVolumeEraseReportsAWriteFailure: when the claimed descriptor refuses
// the zeroing writes, Erase fails with ErrIO and the image is unchanged.
func TestVolumeEraseReportsAWriteFailure(t *testing.T) {
	defer parallel(t)()

	path := formattedVolumeImage(t, "volume-erase-writefail.img", "", "")
	before, err := os.ReadFile(path) // #nosec G304 -- under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}

	sys := eraseClaimOpening(func(name string) (*os.File, error) {
		return os.Open(name) // #nosec G304 -- the locked descriptor's own fd entry
	})
	v, err := Open(context.Background(), path, withTestSys(sys))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = v.Close() }()

	if err := v.Erase(context.Background()); !errors.Is(err, ErrIO) {
		t.Fatalf("Erase whose writes fail = %v, want ErrIO", err)
	}
	after, err := os.ReadFile(path) // #nosec G304 -- under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("Erase whose writes fail changed the image")
	}
}

// TestVolumeEraseReportsASyncFailure: when every write succeeds but the
// final sync fails, Erase still fails with ErrIO rather than reporting a
// crypto-erase that may not have reached the medium.
func TestVolumeEraseReportsASyncFailure(t *testing.T) {
	defer parallel(t)()

	// /dev/null takes every write and refuses fsync (EINVAL); confirm that
	// here so the case below really exercises the sync.
	probe, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := probe.WriteAt(make([]byte, 512), 4096); err != nil {
		t.Fatalf("precondition: a write to %s failed: %v", os.DevNull, err)
	}
	if err := probe.Sync(); err == nil {
		t.Fatalf("precondition: Sync on %s succeeded, want it to fail", os.DevNull)
	}
	_ = probe.Close()

	path := formattedVolumeImage(t, "volume-erase-syncfail.img", "", "")
	sys := eraseClaimOpening(func(string) (*os.File, error) {
		return os.OpenFile(os.DevNull, os.O_RDWR, 0)
	})
	v, err := Open(context.Background(), path, withTestSys(sys))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = v.Close() }()

	if err := v.Erase(context.Background()); !errors.Is(err, ErrIO) {
		t.Fatalf("Erase whose sync fails = %v, want ErrIO", err)
	}
}
