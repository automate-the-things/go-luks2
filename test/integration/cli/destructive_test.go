// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package cli_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/jeremyhahn/go-luks2/test/internal/harness"
)

// #246 against the built binary and real block devices: create on a block
// device asks, refuses existing data, and reports a cancel in its exit
// status (D10, D12); a relative path works (D14).

// blankLoop attaches a zeroed image and returns the loop device and image.
func blankLoop(t *testing.T) (string, string) {
	t.Helper()
	image := filepath.Join(t.TempDir(), "blank.img")
	if err := os.WriteFile(image, make([]byte, 32<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	// Through the harness, so the next run's reaper can detach it if this run dies.
	loop, err := harness.SetupLoopDevice(image)
	if err != nil {
		t.Fatalf("attaching %s: %v", image, err)
	}
	t.Cleanup(func() { detachLoopDevicesBackedBy(t, image) })
	return loop, image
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

// TestCLI_CreateOnABlockDeviceAsksAndRefusesData is #246 D10: create formatted
// a block device without asking and over whatever was on it.
func TestCLI_CreateOnABlockDeviceAsksAndRefusesData(t *testing.T) {
	loop, image := blankLoop(t)
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("lane-d-cli-passphrase"), 0o600); err != nil {
		t.Fatal(err)
	}

	// No answer: refused, non-zero, nothing written.
	if _, stderr, err := runCLIWithInput("", "create", "--key-file", keyFile, loop); err == nil || !strings.Contains(stderr, "canceled") {
		t.Fatalf("create with no confirmation: %v, stderr %q", err, stderr)
	}
	if got, _ := os.ReadFile(image); !bytes.Equal(got, make([]byte, len(got))) {
		t.Fatal("an unconfirmed create wrote to the device")
	}

	// YES: formatted.
	if _, stderr, err := runCLIWithInput("YES\n", "create", "--key-file", keyFile, loop); err != nil {
		t.Fatalf("create with YES: %v\n%s", err, stderr)
	}
	if ok, err := harness.IsLUKS2(loop); err != nil || !ok {
		t.Fatalf("the confirmed create left no LUKS2 header (%v)", err)
	}
	_, before, err := harness.ReadHeader(loop)
	if err != nil {
		t.Fatal(err)
	}

	// A LUKS header is there now: refused even in batch mode, without --force.
	if _, stderr, err := runCLI("create", "--batch-mode", "--key-file", keyFile, loop); err == nil || !strings.Contains(stderr, "a LUKS header") {
		t.Fatalf("create over a LUKS header: %v, stderr %q", err, stderr)
	}
	_, after, err := harness.ReadHeader(loop)
	if err != nil || after.Config == nil || before.Config == nil {
		t.Fatalf("the refused create damaged the header: %v", err)
	}

	// --force: formatted again.
	if _, stderr, err := runCLI("create", "--batch-mode", "--force", "--key-file", keyFile, loop); err != nil {
		t.Fatalf("create --force: %v\n%s", err, stderr)
	}
}

// TestCLI_RelativePathsWork is #246 D14: the documented `luks2 ... vol.luks`
// form failed for every command, because the library takes absolute paths.
func TestCLI_RelativePathsWork(t *testing.T) {
	dir := t.TempDir()
	image := filepath.Join(dir, "vol.luks")
	if err := os.WriteFile(image, make([]byte, 32<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := formatForTest(image, "lane-d-cli-passphrase"); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(binaryPath, "isluks", "--luks2", "vol.luks")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isluks with a relative path: %v\n%s", err, out)
	}
	cmd = exec.Command(binaryPath, "testkey", "vol.luks")
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader("lane-d-cli-passphrase\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("testkey with a relative path: %v\n%s", err, out)
	}
}

// TestCLI_CreateIntegrityOpensInCryptsetup: luks2 create --integrity on a
// block device writes a volume cryptsetup reports with that integrity type,
// opens with the same key file, and reads in full, which holds only if the
// create gave every data sector a valid tag.
func TestCLI_CreateIntegrityOpensInCryptsetup(t *testing.T) {
	if _, err := exec.LookPath("cryptsetup"); err != nil {
		t.Fatalf("cryptsetup is required: %v", err)
	}
	for _, tc := range []struct{ flag, header string }{
		{"hmac-sha256", "hmac(sha256)"},
		{"hmac-sha512", "hmac(sha512)"},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			loop := integrityLoop(t)
			keyFile := filepath.Join(t.TempDir(), "key")
			if err := os.WriteFile(keyFile, []byte("cli-integrity-passphrase"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, stderr, err := runCLI("create", "--batch-mode", "--key-file", keyFile,
				"--pbkdf", "pbkdf2", "--iter-time", "100", "--integrity", tc.flag, loop); err != nil {
				t.Fatalf("create --integrity %s: %v\n%s", tc.flag, err, stderr)
			}

			dump, err := exec.Command("cryptsetup", "luksDump", loop).CombinedOutput() // #nosec G204 -- a loop device this test attached
			if err != nil {
				t.Fatalf("cryptsetup luksDump: %v\n%s", err, dump)
			}
			if !strings.Contains(string(dump), "integrity: "+tc.header) {
				t.Fatalf("cryptsetup luksDump does not name integrity %s:\n%s", tc.header, dump)
			}

			name := runVolume(t, "cli-create-integrity")
			cryptsetup(t, true, "open", "--key-file", keyFile, loop, name)
			// Registered after the loop device's cleanup, so it runs first.
			t.Cleanup(func() { _ = exec.Command("cryptsetup", "close", name).Run() }) // #nosec G204 -- a name runVolume made

			f, err := os.Open(filepath.Join("/dev/mapper", name))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			n, err := io.Copy(io.Discard, f)
			if err != nil {
				t.Fatalf("cryptsetup's mapping of the created volume does not read in full: %v after %d bytes", err, n)
			}
			if n == 0 {
				t.Fatal("cryptsetup's mapping of the created volume is empty")
			}
		})
	}
}

// integrityLoop attaches a zeroed image large enough for a LUKS2 header and
// a dm-integrity data area, and returns the loop device.
func integrityLoop(t *testing.T) string {
	t.Helper()
	image := filepath.Join(t.TempDir(), "integrity.img")
	if err := os.WriteFile(image, make([]byte, 64<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	loop, err := harness.SetupLoopDevice(image)
	if err != nil {
		t.Fatalf("attaching %s: %v", image, err)
	}
	t.Cleanup(func() { detachLoopDevicesBackedBy(t, image) })
	return loop
}
