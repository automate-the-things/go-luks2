// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package interop_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// reencryptKDF keeps the keyslots of these tests cheap: a fixed argon2id
// cost, on every keyslot cryptsetup writes, so the run measures the data
// path rather than a benchmark.
var reencryptKDF = []string{"--pbkdf", "argon2id", "--pbkdf-memory", "32768", "--pbkdf-force-iterations", "4", "--pbkdf-parallel", "1"}

// reencryptVolume formats an image with cryptsetup, attaches it to an
// inactive loop device and writes plaintext through cryptsetup's mapping,
// which it closes again before returning.
func reencryptVolume(t *testing.T, name string, sizeMiB int, format ...string) (string, fipsPlaintext) {
	t.Helper()
	requireCryptsetupDeclared(t)
	image := filepath.Join(t.TempDir(), name+".img")
	if err := createTestFile(image, sizeMiB); err != nil {
		t.Fatalf("creating the image failed: %v", err)
	}
	args := append([]string{"luksFormat", "--type", "luks2", "--batch-mode"}, reencryptKDF...)
	args = append(append(args, format...), image)
	cryptsetupWithPassphrase(t, args...)
	loopDev := attachLoop(t, image)

	plaintext := newFIPSPlaintext(t)
	volume := runVolume(t, name+"-write")
	defer releaseVolume(t, volume)
	cryptsetupOpen(t, loopDev, volume)
	plaintext.write(t, volume)
	lockWithRetry(t, volume)
	return loopDev, plaintext
}

// inReencryption reports whether cryptsetup sees the online-reencrypt
// requirement on device.
func inReencryption(t *testing.T, device string) bool {
	t.Helper()
	return strings.Contains(run(t, "cryptsetup", "luksDump", device), "online-reencrypt")
}

// assertCryptsetupReads maps device with cryptsetup and requires the
// plaintext back, then checks that no reencryption is left on the header.
func assertCryptsetupReads(t *testing.T, device string, plaintext fipsPlaintext, name, who string) {
	t.Helper()
	if inReencryption(t, device) {
		t.Fatalf("%s left the volume in reencryption", who)
	}
	volume := runVolume(t, name)
	defer releaseVolume(t, volume)
	cryptsetupOpen(t, device, volume)
	plaintext.assertReads(t, volume, who)
	lockWithRetry(t, volume)
}

func reencryptPass(t *testing.T) enclave.ByteAccess {
	t.Helper()
	pass, err := enclave.NewMemoryCopy([]byte(fipsImportPassphrase))
	if err != nil {
		t.Fatalf("NewMemoryCopy: %v", err)
	}
	t.Cleanup(func() { _ = pass.Destroy() })
	return pass
}

// resumeOurs continues a reencryption on device with this library.
func resumeOurs(t *testing.T, device string) {
	t.Helper()
	ctx := context.Background()
	v, err := luks2.Open(ctx, device)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = v.Close() }()
	var last luks2.ReencryptProgress
	key, err := v.ResumeReencrypt(ctx, reencryptPass(t), luks2.ReencryptParams{
		Progress: func(p luks2.ReencryptProgress) { last = p },
	})
	if err != nil {
		t.Fatalf("ResumeReencrypt: %v", err)
	}
	key.Destroy()
	if last.Total == 0 || last.Done != last.Total {
		t.Fatalf("the last progress report is %+v, want done at the total", last)
	}
}

// TestInteropResumeCryptsetupInitOnly: cryptsetup writes the reencryption
// metadata and moves no data (reencrypt --init-only); this library runs the
// whole data path and cryptsetup maps the result.
func TestInteropResumeCryptsetupInitOnly(t *testing.T) {
	loopDev, plaintext := reencryptVolume(t, "reenc-init-only", 64)
	args := append([]string{"reencrypt", "--init-only", "--batch-mode"}, reencryptKDF...)
	cryptsetupWithPassphrase(t, append(args, loopDev)...)
	if !inReencryption(t, loopDev) {
		t.Fatal("cryptsetup reencrypt --init-only left no reencryption; the test would measure nothing")
	}
	resumeOurs(t, loopDev)
	assertCryptsetupReads(t, loopDev, plaintext, "reenc-init-only-read", "cryptsetup, after this library finished its reencryption")
}

// interruptCryptsetup continues a reencryption on device with cryptsetup and
// kills it after a while, as a crash or power loss would. A SIGINT would not
// do: cryptsetup finishes its run on one it takes before or inside the loop,
// and the test would measure nothing.
func interruptCryptsetup(t *testing.T, device, hotzone string, after time.Duration) {
	t.Helper()
	cmd := cryptsetupCommand(fipsImportPassphrase, "reencrypt", "--resume-only", "--batch-mode", "--hotzone-size", hotzone, device)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting cryptsetup reencrypt: %v", err)
	}
	time.Sleep(after)
	_ = cmd.Process.Kill()
	err := cmd.Wait()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		t.Fatalf("cryptsetup reencrypt: %v\n%s", err, out.String())
	}
	if !inReencryption(t, device) {
		t.Fatalf("cryptsetup finished before the interrupt; the test would measure nothing\n%s", out.String())
	}
}

// recordedHotZone returns where on device the hot zone its header records
// lies, and its length; ok is false between zones.
func recordedHotZone(t *testing.T, device string) (offset, length int64, ok bool) {
	t.Helper()
	var doc struct {
		Segments map[string]struct {
			Offset string   `json:"offset"`
			Size   string   `json:"size"`
			Flags  []string `json:"flags"`
		} `json:"segments"`
	}
	if err := json.Unmarshal([]byte(run(t, "cryptsetup", "luksDump", "--dump-json-metadata", device)), &doc); err != nil {
		t.Fatalf("the metadata of %s: %v", device, err)
	}
	for _, seg := range doc.Segments {
		if !slices.Contains(seg.Flags, "in-reencryption") {
			continue
		}
		var err error
		if offset, err = strconv.ParseInt(seg.Offset, 10, 64); err != nil {
			t.Fatalf("hot zone offset: %v", err)
		}
		if length, err = strconv.ParseInt(seg.Size, 10, 64); err != nil {
			t.Fatalf("hot zone size: %v", err)
		}
		return offset, length, true
	}
	return 0, 0, false
}

// TestInteropResumeInterruptedCryptsetup: cryptsetup is killed in the middle
// of its run, leaving its last checkpoint and possibly a hot zone. A 4 KiB
// hot zone is one write, which a kill leaves done or not done, so this
// library resumes from wherever the kill landed.
func TestInteropResumeInterruptedCryptsetup(t *testing.T) {
	loopDev, plaintext := reencryptVolume(t, "reenc-interrupted", 256)
	args := append([]string{"reencrypt", "--init-only", "--batch-mode"}, reencryptKDF...)
	cryptsetupWithPassphrase(t, append(args, loopDev)...)
	// 4 KiB hot zones make the run tens of thousands of zones, each with its
	// header commits, so it runs for well over a minute. A kill that lands
	// before the run starts leaves the init-only state, still a reencryption
	// for this library to resume.
	interruptCryptsetup(t, loopDev, "4k", time.Second)
	resumeOurs(t, loopDev)
	assertCryptsetupReads(t, loopDev, plaintext, "reenc-interrupted-read", "cryptsetup, after this library resumed its interrupted run")
}

// TestInteropResumeCryptsetupHotZoneStillOld: cryptsetup committed a
// checksum hot zone and stopped before it wrote any of it. The kill is
// repeated until it lands inside a zone, and the zone's old ciphertext is
// then put back, so the state under test does not depend on when the kill
// came. This library must finish that run itself.
func TestInteropResumeCryptsetupHotZoneStillOld(t *testing.T) {
	loopDev, plaintext := reencryptVolume(t, "reenc-zone-old", 256)
	dev, err := os.OpenFile(loopDev, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dev.Close() }()
	// The rotation moves no data, so a zone's old ciphertext is what lay at
	// its offset before.
	old := filepath.Join(t.TempDir(), "old.img")
	before, err := os.Create(old)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = before.Close() }()
	if _, err := io.Copy(before, dev); err != nil {
		t.Fatalf("copying the volume: %v", err)
	}

	args := append([]string{"reencrypt", "--init-only", "--batch-mode", "--resilience", "checksum"}, reencryptKDF...)
	cryptsetupWithPassphrase(t, append(args, loopDev)...)
	var offset, length int64
	for i, ok := 0, false; !ok; i++ {
		if i == 40 {
			t.Fatal("no kill of cryptsetup landed inside a hot zone")
		}
		interruptCryptsetup(t, loopDev, "64k", 700*time.Millisecond+time.Duration(i)*13*time.Millisecond)
		offset, length, ok = recordedHotZone(t, loopDev)
	}
	zone := make([]byte, length)
	if _, err := before.ReadAt(zone, offset); err != nil {
		t.Fatalf("reading the old hot zone: %v", err)
	}
	if _, err := dev.WriteAt(zone, offset); err != nil {
		t.Fatalf("putting the old hot zone back: %v", err)
	}
	if err := dev.Sync(); err != nil {
		t.Fatal(err)
	}
	if at, _, ok := recordedHotZone(t, loopDev); !ok || at != offset {
		t.Fatalf("the header no longer records the hot zone at %d", offset)
	}

	resumeOurs(t, loopDev)
	assertCryptsetupReads(t, loopDev, plaintext, "reenc-zone-old-read", "cryptsetup, after this library went back before its hot zone")
}

// TestInteropCryptsetupResumesOurs: this library's rotation is canceled part
// way, and cryptsetup reencrypt --resume-only finishes it.
func TestInteropCryptsetupResumesOurs(t *testing.T) {
	for _, res := range []string{luks2.ReencryptResilienceChecksum, luks2.ReencryptResilienceJournal, luks2.ReencryptResilienceNone} {
		t.Run(res, func(t *testing.T) {
			// A checksum hot zone is the reencrypt keyslot area's hash count
			// times the sector size, capped at 1 GiB: with the default 16 MiB
			// keyslots area one zone covers the whole volume and the run ends
			// before the cancel is seen. A 1 MiB keyslots area and 512-byte
			// sectors cut the run into several zones, as cryptsetup would.
			loopDev, plaintext := reencryptVolume(t, "reenc-cs-resumes-"+res, 64, "--sector-size", "512", "--luks2-keyslots-size", "1048576")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			v, err := luks2.Open(ctx, loopDev)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			key, err := v.Unlock(ctx, reencryptPass(t))
			if err != nil {
				t.Fatalf("Unlock: %v", err)
			}
			_, err = v.Reencrypt(ctx, key, luks2.ReencryptParams{
				Resilience: res,
				Keyslots:   []luks2.ReencryptKeyslot{{Slot: 0, Pass: reencryptPass(t)}},
				Progress: func(p luks2.ReencryptProgress) {
					if p.Done >= p.Total/3 {
						cancel()
					}
				},
			})
			key.Destroy()
			_ = v.Close()
			// A fresh checksum run is refused: the write path guarantees no
			// untorn block, so a crash could lose a zone. Nothing changes.
			if res == luks2.ReencryptResilienceChecksum {
				if !errors.Is(err, luks2.ErrUnsupported) {
					t.Fatalf("Reencrypt under checksum: %v, want ErrUnsupported", err)
				}
				if inReencryption(t, loopDev) {
					t.Fatal("the refused checksum rotation left the volume in reencryption")
				}
				assertCryptsetupReads(t, loopDev, plaintext, "reenc-cs-resumes-read-"+res, "cryptsetup, after this library refused a checksum rotation")
				return
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Reencrypt canceled part way: %v, want context.Canceled", err)
			}
			if !inReencryption(t, loopDev) {
				t.Fatal("the canceled rotation left no reencryption; the test would measure nothing")
			}
			if out, ok := cryptsetupWithStdin(t, fipsImportPassphrase, "reencrypt", "--resume-only", "--batch-mode", loopDev); !ok {
				t.Fatalf("cryptsetup reencrypt --resume-only refused this library's run:\n%s", out)
			}
			assertCryptsetupReads(t, loopDev, plaintext, "reenc-cs-resumes-read-"+res, "cryptsetup, after it resumed this library's rotation")
		})
	}
}

// TestInteropOurRotationOpensInCryptsetup: a finished rotation, with a cipher
// change and a second keyslot rebound, opens in cryptsetup under every
// passphrase.
func TestInteropOurRotationOpensInCryptsetup(t *testing.T) {
	const second = "a second interop passphrase"
	loopDev, plaintext := reencryptVolume(t, "reenc-ours", 64, "--cipher", "aes-xts-plain64", "--key-size", "512")
	keyFile := filepath.Join(t.TempDir(), "second.key")
	if err := os.WriteFile(keyFile, []byte(second), 0o600); err != nil {
		t.Fatalf("writing the key file: %v", err)
	}
	addKey := append(append([]string{"luksAddKey", "--batch-mode"}, reencryptKDF...), loopDev, keyFile)
	if out, ok := cryptsetupWithStdin(t, fipsImportPassphrase, addKey...); !ok {
		t.Fatalf("cryptsetup luksAddKey:\n%s", out)
	}

	ctx := context.Background()
	v, err := luks2.Open(ctx, loopDev)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = v.Close() }()
	key, err := v.Unlock(ctx, reencryptPass(t))
	if err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	defer func() { key.Destroy() }()
	pass2, err := enclave.NewMemoryCopy([]byte(second))
	if err != nil {
		t.Fatalf("NewMemoryCopy: %v", err)
	}
	defer func() { _ = pass2.Destroy() }()
	nk, err := v.Reencrypt(ctx, key, luks2.ReencryptParams{
		Cipher:   "aes-cbc-essiv:sha256",
		KeySize:  256,
		Keyslots: []luks2.ReencryptKeyslot{{Slot: 0, Pass: reencryptPass(t)}, {Slot: 1, Pass: pass2}},
	})
	if err != nil {
		t.Fatalf("Reencrypt: %v", err)
	}
	nk.Destroy()

	dump := run(t, "cryptsetup", "luksDump", loopDev)
	if !strings.Contains(dump, "aes-cbc-essiv:sha256") {
		t.Fatalf("cryptsetup does not see the new cipher:\n%s", dump)
	}
	for _, p := range []string{fipsImportPassphrase, second} {
		if out, ok := cryptsetupWithStdin(t, p, "open", "--test-passphrase", loopDev); !ok {
			t.Fatalf("a rebound passphrase does not open the rotated volume in cryptsetup:\n%s", out)
		}
	}
	assertCryptsetupReads(t, loopDev, plaintext, "reenc-ours-read", "cryptsetup, after this library's rotation")
}
