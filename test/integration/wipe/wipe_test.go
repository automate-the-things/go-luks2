// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package wipe_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/jeremyhahn/go-luks2/pkg/wipe"
	"github.com/jeremyhahn/go-luks2/test/internal/harness"
)

// patternsOf returns passes copies of p, the shape wipe.Params.Patterns
// wants for what WipeOptions{Passes, Random} used to spell.
func patternsOf(passes int, random bool) []wipe.Pattern {
	p := wipe.Zeros
	if random {
		p = wipe.Random
	}
	out := make([]wipe.Pattern, passes)
	for i := range out {
		out[i] = p
	}
	return out
}

func formatTmp(t *testing.T, path string, size int64) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}
	if err := f.Truncate(size); err != nil {
		f.Close()
		t.Fatalf("Failed to truncate: %v", err)
	}
	f.Close()

	if err := formatForTest(path, "test-password"); err != nil {
		t.Fatalf("Format failed: %v", err)
	}
}

// formatForTest formats path as a minimal PBKDF2 LUKS2 container, the way
// the pre-redesign library's free function Format did
// before B.6 moved Format behind (*luks2.Volume).Format.
func formatForTest(path, passphrase string) error {
	ctx := context.Background()
	v, err := luks2.Open(ctx, path)
	if err != nil {
		return err
	}
	defer func() { _ = v.Close() }()

	pass, err := enclave.NewMemoryCopy([]byte(passphrase))
	if err != nil {
		return err
	}
	defer func() { _ = pass.Destroy() }()

	return v.Format(ctx, pass, luks2.FormatParams{
		KDF: luks2.KDFParams{Type: luks2.KDFPBKDF2, IterTime: time.Millisecond},
	})
}

// addKeyForTest adds a PBKDF2 keyslot, the way the pre-redesign library's
// free function AddKey did before B.6 moved AddKey behind
// (*luks2.Volume).AddKeyslot.
func addKeyForTest(path, existing, newPassphrase string) error {
	ctx := context.Background()
	v, err := luks2.Open(ctx, path)
	if err != nil {
		return err
	}
	defer func() { _ = v.Close() }()

	pass, err := enclave.NewMemoryCopy([]byte(existing))
	if err != nil {
		return err
	}
	defer func() { _ = pass.Destroy() }()

	key, err := v.Unlock(ctx, pass)
	if err != nil {
		return err
	}
	defer key.Destroy()

	newCred, err := enclave.NewMemoryCopy([]byte(newPassphrase))
	if err != nil {
		return err
	}
	defer func() { _ = newCred.Destroy() }()

	_, err = v.AddKeyslot(ctx, key, newCred, luks2.KeyslotParams{
		Priority: luks2.PriorityNormal,
		KDF:      luks2.KDFParams{Type: luks2.KDFPBKDF2, IterTime: time.Millisecond},
	})
	return err
}

func TestWipeHeader(t *testing.T) {
	tmpfile := "/tmp/test-luks-wipe-header.img"
	defer os.Remove(tmpfile)
	formatTmp(t, tmpfile, 50*1024*1024)

	if _, _, err := harness.ReadHeader(tmpfile); err != nil {
		t.Fatalf("Header should be readable before wipe: %v", err)
	}

	v, err := luks2.Open(context.Background(), tmpfile)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if err := v.Erase(context.Background()); err != nil {
		t.Fatalf("Erase failed: %v", err)
	}
	_ = v.Close()

	if _, _, err := harness.ReadHeader(tmpfile); err == nil {
		t.Fatal("Header should not be readable after wipe")
	}
}

func TestWipeFull(t *testing.T) {
	tmpfile := "/tmp/test-luks-wipe-full.img"
	defer os.Remove(tmpfile)
	formatTmp(t, tmpfile, 32*1024*1024)

	if err := wipe.Sanitize(context.Background(), tmpfile, wipe.Params{Patterns: patternsOf(1, true)}); err != nil {
		t.Fatalf("Sanitize failed: %v", err)
	}

	if _, err := os.Stat(tmpfile); err != nil {
		t.Fatal("File should still exist after wipe")
	}
	if _, _, err := harness.ReadHeader(tmpfile); err == nil {
		t.Fatal("Header should not be readable after full wipe")
	}
}

func TestWipeMultiplePasses(t *testing.T) {
	// One sector past a whole number of 1 MiB chunks, so the last write of
	// each pass is a short one.
	const size = 32*1024*1024 + 512
	tmpfile := filepath.Join(t.TempDir(), "test-luks-wipe-multi.img")
	if err := os.WriteFile(tmpfile, markedBytes(size), 0o600); err != nil {
		t.Fatalf("Failed to write the pattern: %v", err)
	}

	// Two random passes, then zeros: a missing last pass leaves random data.
	patterns := append(patternsOf(2, true), patternsOf(1, false)...)
	var ran []wipe.Pattern
	progress := func(p wipe.Progress) {
		if p.Written == p.Total {
			ran = append(ran, p.Pattern)
		}
	}
	if err := wipe.Sanitize(context.Background(), tmpfile, wipe.Params{Patterns: patterns, Progress: progress}); err != nil {
		t.Fatalf("Sanitize with 3 passes failed: %v", err)
	}
	if !slices.Equal(ran, patterns) {
		t.Errorf("completed passes %v, want %v", ran, patterns)
	}

	got, err := os.ReadFile(tmpfile)
	if err != nil {
		t.Fatalf("Failed to read the wiped file: %v", err)
	}
	if len(got) != size {
		t.Fatalf("the wiped file is %d bytes, want %d", len(got), size)
	}
	requireZeros(t, got)
}

// markedBytes returns size bytes of a repeating pattern with no zero byte.
func markedBytes(size int) []byte {
	const mark = "SENSITIVE_DATA_MARKER_"
	return bytes.Repeat([]byte(mark), size/len(mark)+1)[:size]
}

// requireZeros fails the test at the first non-zero byte of b.
func requireZeros(t *testing.T, b []byte) {
	t.Helper()
	if i := slices.IndexFunc(b, func(c byte) bool { return c != 0 }); i >= 0 {
		t.Fatalf("Non-zero byte at offset %d: 0x%02x", i, b[i])
	}
}

func TestWipeKeyslot(t *testing.T) {
	tmpfile := filepath.Join(t.TempDir(), "test-luks-wipe-keyslot.img")
	defer os.Remove(tmpfile)
	formatTmp(t, tmpfile, 50*1024*1024)

	// See wipe_integration_test.go (now moved): WipeKeyslot must refuse to
	// destroy a volume's only keyslot, the same last-keyslot
	// guard KillKeyslot already has.
	if err := harness.WipeKeyslot(tmpfile, 0); err == nil {
		t.Fatal("WipeKeyslot destroyed the only keyslot that can open this volume, and reported success")
	} else if !errors.Is(err, luks2.ErrLastKeyslot) {
		t.Fatalf("WipeKeyslot was refused for some other reason than the guard: %v", err)
	}

	func() {
		loopDev, err := harness.SetupLoopDevice(tmpfile)
		if err != nil {
			t.Fatalf("Failed to setup loop device: %v", err)
		}
		defer func() { _ = harness.DetachLoopDevice(loopDev) }()

		vol := runVolume(t, "test-wipe-keyslot")
		defer releaseVolume(t, vol)

		if err := Unlock(loopDev, []byte("test-password"), vol); err != nil {
			t.Fatalf("the volume no longer unlocks after a REFUSED WipeKeyslot: %v", err)
		}
	}()

	if err := addKeyForTest(tmpfile, "test-password", "second-password"); err != nil {
		t.Fatalf("AddKey failed: %v", err)
	}
	if err := harness.WipeKeyslot(tmpfile, 1); err != nil {
		t.Fatalf("WipeKeyslot refused a removal that leaves a working keyslot: %v", err)
	}
	if err := harness.TestKey(tmpfile, []byte("second-password")); err == nil {
		t.Fatal("the wiped credential still opens the volume")
	}
	if err := harness.TestKey(tmpfile, []byte("test-password")); err != nil {
		t.Fatalf("the surviving credential no longer opens the volume: %v", err)
	}
}

func TestWipeErrors(t *testing.T) {
	tests := []struct {
		name   string
		device string
		params wipe.Params
		want   error
	}{
		{"nonexistent-device", "/nonexistent/device", wipe.Params{Patterns: patternsOf(1, false)}, luks2.ErrDeviceNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := wipe.Sanitize(context.Background(), tt.device, tt.params); !errors.Is(err, tt.want) {
				t.Fatalf("Sanitize = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestWipeEmptyParamsZeroesTheWholeFile(t *testing.T) {
	// One sector past a whole number of 1 MiB chunks, so the last write is a
	// short one.
	const size = 4*1024*1024 + 512
	tmpfile := filepath.Join(t.TempDir(), "test-luks-wipe-empty-params.img")
	if err := os.WriteFile(tmpfile, markedBytes(size), 0o600); err != nil {
		t.Fatalf("Failed to write the pattern: %v", err)
	}

	if err := wipe.Sanitize(context.Background(), tmpfile, wipe.Params{}); err != nil {
		t.Fatalf("Sanitize with empty params failed: %v", err)
	}

	got, err := os.ReadFile(tmpfile)
	if err != nil {
		t.Fatalf("Failed to read the wiped file: %v", err)
	}
	if len(got) != size {
		t.Fatalf("the wiped file is %d bytes, want %d", len(got), size)
	}
	requireZeros(t, got)
}

// The pass is random, so zeros read back through the device come only from
// the discard. A discard the device refuses is ignored
// (docs/wipe/engineering.md) and the random pass is what must be left.
func TestWipeWithTrimOnLoopDevice(t *testing.T) {
	const size = 20 * 1024 * 1024
	tmpfile := filepath.Join(t.TempDir(), "test-luks-wipe-trim-loop.img")
	original := markedBytes(size)
	if err := os.WriteFile(tmpfile, original, 0o600); err != nil {
		t.Fatalf("Failed to write the pattern: %v", err)
	}
	discards := punchesHoles(t, tmpfile)

	loopDev, err := harness.SetupLoopDevice(tmpfile)
	if err != nil {
		t.Fatalf("Failed to setup loop device: %v", err)
	}
	defer func() {
		if err := harness.DetachLoopDevice(loopDev); err != nil {
			t.Errorf("Failed to detach %s: %v", loopDev, err)
		}
	}()

	if err := formatForTest(loopDev, "test-password"); err != nil {
		t.Fatalf("Format failed: %v", err)
	}
	if err := wipe.Sanitize(context.Background(), loopDev, wipe.Params{Patterns: patternsOf(1, true), Discard: true}); err != nil {
		t.Fatalf("Sanitize with discard failed: %v", err)
	}

	if _, _, err := harness.ReadHeader(loopDev); err == nil {
		t.Fatal("Header should not be readable after wipe")
	}
	got, err := os.ReadFile(loopDev)
	if err != nil {
		t.Fatalf("Failed to read %s: %v", loopDev, err)
	}
	if len(got) != size {
		t.Fatalf("%s holds %d bytes, want %d", loopDev, len(got), size)
	}
	if discards {
		requireZeros(t, got)
		return
	}

	t.Log("the backing filesystem punches no holes: the discard is refused and ignored")
	const block = 4096
	zeros := make([]byte, block)
	for off := 0; off < size; off += block {
		b := got[off : off+block]
		if bytes.Equal(b, original[off:off+block]) {
			t.Fatalf("the block at offset %d still holds the original data", off)
		}
		if bytes.Equal(b, zeros) {
			t.Fatalf("the block at offset %d is zeros, want the random pass", off)
		}
	}
}

// punchesHoles reports whether the filesystem holding path can deallocate a
// range of it, which is how a loop device carries out a discard. It punches
// out the first block of path.
func punchesHoles(t *testing.T, path string) bool {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("Failed to open %s: %v", path, err)
	}
	defer func() { _ = f.Close() }()

	err = unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, 0, 4096)
	if err != nil && !errors.Is(err, unix.EOPNOTSUPP) {
		t.Fatalf("Failed to punch a hole in %s: %v", path, err)
	}
	return err == nil
}

func TestWipeWithTrimOnBlockDevice(t *testing.T) {
	tmpfile := filepath.Join(t.TempDir(), "test-luks-wipe-trim-blk.img")
	defer os.Remove(tmpfile)

	f, err := os.Create(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}
	if err := f.Truncate(30 * 1024 * 1024); err != nil {
		f.Close()
		t.Fatalf("Failed to truncate: %v", err)
	}
	f.Close()

	loopDev, err := harness.SetupLoopDevice(tmpfile)
	if err != nil {
		t.Fatalf("Failed to setup loop device: %v", err)
	}
	defer harness.DetachLoopDevice(loopDev)

	if err := formatForTest(loopDev, "test-password"); err != nil {
		t.Fatalf("Format failed: %v", err)
	}

	// TRIM may fail on a loop device; the wipe passes must still succeed.
	if err := wipe.Sanitize(context.Background(), loopDev, wipe.Params{Patterns: patternsOf(1, false), Discard: true}); err != nil {
		t.Fatalf("Sanitize with discard failed: %v", err)
	}

	if _, _, err := harness.ReadHeader(loopDev); err == nil {
		t.Fatal("Header should not be readable after wipe")
	}
}

func TestWipeMultiplePassesWithTrim(t *testing.T) {
	tmpfile := "/tmp/test-luks-wipe-multi-trim.img"
	defer os.Remove(tmpfile)
	formatTmp(t, tmpfile, 32*1024*1024)

	if err := wipe.Sanitize(context.Background(), tmpfile, wipe.Params{Patterns: patternsOf(3, true), Discard: true}); err != nil {
		t.Fatalf("Sanitize with 3 passes and discard failed: %v", err)
	}
}

func TestWipeSecurityVerification(t *testing.T) {
	tmpfile := "/tmp/test-luks-wipe-security.img"
	defer os.Remove(tmpfile)

	testSize := int64(10 * 1024 * 1024)
	f, err := os.Create(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}

	pattern := []byte("SENSITIVE_DATA_MARKER_")
	buf := make([]byte, 1024*1024)
	for i := 0; i < len(buf); i += len(pattern) {
		copy(buf[i:], pattern)
	}
	for written := int64(0); written < testSize; {
		n, err := f.Write(buf)
		if err != nil {
			f.Close()
			t.Fatalf("Failed to write pattern: %v", err)
		}
		written += int64(n)
	}
	f.Close()

	if err := wipe.Sanitize(context.Background(), tmpfile, wipe.Params{Patterns: patternsOf(1, false)}); err != nil {
		t.Fatalf("Sanitize failed: %v", err)
	}

	result, err := os.ReadFile(tmpfile)
	if err != nil {
		t.Fatalf("Failed to read result: %v", err)
	}

	for i := 0; i <= len(result)-len(pattern); i++ {
		if string(result[i:i+len(pattern)]) == string(pattern) {
			t.Fatalf("Found sensitive pattern at offset %d - wipe failed!", i)
		}
	}
	for i, b := range result {
		if b != 0 {
			t.Fatalf("Non-zero byte at offset %d: 0x%02x", i, b)
		}
	}
}

func TestWipeRandomSecurityVerification(t *testing.T) {
	tmpfile := "/tmp/test-luks-wipe-random-security.img"
	defer os.Remove(tmpfile)

	testSize := int64(5 * 1024 * 1024)
	f, err := os.Create(tmpfile)
	if err != nil {
		t.Fatalf("Failed to create file: %v", err)
	}
	zeros := make([]byte, 1024*1024)
	for written := int64(0); written < testSize; {
		n, err := f.Write(zeros)
		if err != nil {
			f.Close()
			t.Fatalf("Failed to write zeros: %v", err)
		}
		written += int64(n)
	}
	f.Close()

	if err := wipe.Sanitize(context.Background(), tmpfile, wipe.Params{Patterns: patternsOf(1, true)}); err != nil {
		t.Fatalf("Random sanitize failed: %v", err)
	}

	result, err := os.ReadFile(tmpfile)
	if err != nil {
		t.Fatalf("Failed to read result: %v", err)
	}

	nonZeroCount := 0
	for _, b := range result {
		if b != 0 {
			nonZeroCount++
		}
	}
	minExpected := len(result) / 10
	if nonZeroCount < minExpected {
		t.Fatalf("Too few non-zero bytes after random wipe: %d (expected at least %d)", nonZeroCount, minExpected)
	}
}

func TestWipeKeyslotWithTrim(t *testing.T) {
	tmpfile := "/tmp/test-luks-wipe-keyslot-trim.img"
	defer os.Remove(tmpfile)
	formatTmp(t, tmpfile, 50*1024*1024)

	_, metadata, err := harness.ReadHeader(tmpfile)
	if err != nil {
		t.Fatalf("Failed to read header: %v", err)
	}
	if _, ok := metadata.Keyslots["0"]; !ok {
		t.Fatal("Keyslot 0 should exist")
	}

	if err := harness.WipeKeyslot(tmpfile, 0); err == nil {
		t.Fatal("WipeKeyslot destroyed the only keyslot that can open this volume, and reported success")
	} else if !errors.Is(err, luks2.ErrLastKeyslot) {
		t.Fatalf("WipeKeyslot was refused for some other reason than the guard: %v", err)
	}

	_, metadata, err = harness.ReadHeader(tmpfile)
	if err != nil {
		t.Fatalf("Failed to read header after the refusal: %v", err)
	}
	if _, ok := metadata.Keyslots["0"]; !ok {
		t.Fatal("WipeKeyslot was refused AND the keyslot was removed anyway")
	}

	if err := addKeyForTest(tmpfile, "test-password", "second-password"); err != nil {
		t.Fatalf("AddKey failed: %v", err)
	}
	if err := harness.WipeKeyslot(tmpfile, 1); err != nil {
		t.Fatalf("WipeKeyslot refused a removal that leaves a working keyslot: %v", err)
	}
	_, metadata, err = harness.ReadHeader(tmpfile)
	if err != nil {
		t.Fatalf("Failed to read header after wipe: %v", err)
	}
	if _, ok := metadata.Keyslots["1"]; ok {
		t.Fatal("Keyslot 1 should be wiped")
	}
}

func TestWipeWithDataVerification(t *testing.T) {
	tmpfile := "/tmp/test-luks-wipe-e2e.img"
	defer os.Remove(tmpfile)
	formatTmp(t, tmpfile, 20*1024*1024)

	hdr, _, err := harness.ReadHeader(tmpfile)
	if err != nil {
		t.Fatalf("Failed to read header: %v", err)
	}
	if string(hdr.Magic[:]) != header.Magic {
		t.Fatalf("Invalid magic before wipe: %v", hdr.Magic)
	}

	if err := wipe.Sanitize(context.Background(), tmpfile, wipe.Params{Patterns: patternsOf(2, true), Discard: true}); err != nil {
		t.Fatalf("Sanitize failed: %v", err)
	}

	rf, err := os.Open(tmpfile)
	if err != nil {
		t.Fatalf("Failed to open wiped file: %v", err)
	}
	defer rf.Close()

	magic := make([]byte, 6)
	if _, err := rf.Read(magic); err != nil {
		t.Fatalf("Failed to read magic: %v", err)
	}
	if string(magic) == header.Magic {
		t.Fatal("LUKS2 magic should be wiped")
	}
}

func TestWipeConcurrentAccess(t *testing.T) {
	tmpfile := "/tmp/test-luks-wipe-concurrent.img"
	defer os.Remove(tmpfile)
	formatTmp(t, tmpfile, 32*1024*1024)

	done := make(chan error, 2)

	go func() {
		done <- wipe.Sanitize(context.Background(), tmpfile, wipe.Params{Patterns: patternsOf(3, true)})
	}()
	go func() {
		done <- wipe.Sanitize(context.Background(), tmpfile, wipe.Params{Patterns: patternsOf(3, false)})
	}()

	err1 := <-done
	err2 := <-done

	successCount := 0
	if err1 == nil {
		successCount++
	}
	if err2 == nil {
		successCount++
	}
	if successCount == 0 {
		t.Fatalf("Both wipes failed: err1=%v, err2=%v", err1, err2)
	}
}
