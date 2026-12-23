// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

func TestKDFFlagsArgon2InvalidMemoryAndParallel(t *testing.T) {
	f := newFlags("create")
	kdf := declareKDFFlags(f)
	if _, err := f.parse([]string{"--pbkdf-memory", "not-a-number"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, _, err := kdf.resolve(); err == nil {
		t.Fatal("resolve: want an error for a non-numeric --pbkdf-memory")
	}

	f2 := newFlags("create")
	kdf2 := declareKDFFlags(f2)
	if _, err := f2.parse([]string{"--pbkdf-parallel", "not-a-number"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, _, err := kdf2.resolve(); err == nil {
		t.Fatal("resolve: want an error for a non-numeric --pbkdf-parallel")
	}
}

func TestKDFFlagsPBKDF2InvalidHash(t *testing.T) {
	f := newFlags("create")
	kdf := declareKDFFlags(f)
	if _, err := f.parse([]string{"--pbkdf", "pbkdf2", "--hash", "sha1"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, _, err := kdf.resolve(); err == nil {
		t.Fatal("resolve: want an error for --hash sha1")
	}
}

func TestRunRecoveryGenerateLengthTooShort(t *testing.T) {
	e, _, _, _, _ := newTestEnv(&bytes.Buffer{})
	if err := runRecoveryGenerate(context.Background(), e, []string{"--length", "4"}); err == nil {
		t.Fatal("runRecoveryGenerate: want an error for a length below the minimum")
	}
}

func TestRunRecoveryGenerateOutputSaveFailure(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "nonexistent-dir", "key.txt")
	e, _, _, _, stderr := newTestEnv(&bytes.Buffer{})

	if err := runRecoveryGenerate(context.Background(), e, []string{"--output", outputPath}); err == nil {
		t.Fatal("runRecoveryGenerate: want an error when the output directory does not exist")
	}
	if stderr.Len() == 0 {
		t.Error("stderr should report the save failure")
	}
}

func TestRunRecoveryAddOutputSaveFailure(t *testing.T) {
	path := newTestVolumeImage(t, "recovery-add-savefail.img")
	outputPath := filepath.Join(t.TempDir(), "nonexistent-dir", "key.txt")

	e, _, _, stdout, stderr := newTestEnv(bytes.NewBufferString(testPassphrase + "\n"))
	args := append(append([]string{}, fastKDFArgs...), "--output", outputPath, path)
	if err := runRecoveryAdd(context.Background(), e, args); err == nil {
		t.Fatal("runRecoveryAdd: want an error when the output directory does not exist")
	}
	if !strings.Contains(stdout.String(), "RECOVERY KEY") {
		t.Errorf("stdout = %q, want the key to still have been shown", stdout.String())
	}
	if stderr.Len() == 0 {
		t.Error("stderr should warn that the key was not saved")
	}
}

// existingKeyFile writes a file that --output must refuse to overwrite and
// returns its path and bytes.
func existingKeyFile(t *testing.T) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key.txt")
	want := []byte("an operator's earlier recovery key file\n")
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, want
}

func assertFileBytes(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s was changed: got %q, want %q", path, got, want)
	}
}

func TestRunRecoveryGenerateOutputRefusesExistingFile(t *testing.T) {
	outputPath, before := existingKeyFile(t)
	e, _, _, _, stderr := newTestEnv(bytes.NewBufferString(""))
	if err := runRecoveryGenerate(context.Background(), e, []string{"--output", outputPath}); err == nil {
		t.Fatal("runRecoveryGenerate: want an error when --output already exists")
	}
	assertFileBytes(t, outputPath, before)
	if !strings.Contains(stderr.String(), "NOT saved") {
		t.Errorf("stderr = %q, want it to say the key was not saved", stderr.String())
	}
}

func TestRunRecoveryAddOutputRefusesExistingFile(t *testing.T) {
	path := newTestVolumeImage(t, "recovery-add-exists.img")
	outputPath, before := existingKeyFile(t)
	e, _, _, _, stderr := newTestEnv(bytes.NewBufferString(testPassphrase + "\n"))
	args := append(append([]string{}, fastKDFArgs...), "--output", outputPath, path)
	if err := runRecoveryAdd(context.Background(), e, args); err == nil {
		t.Fatal("runRecoveryAdd: want an error when --output already exists")
	}
	assertFileBytes(t, outputPath, before)
	if !strings.Contains(stderr.String(), "NOT saved") {
		t.Errorf("stderr = %q, want it to say the key was not saved", stderr.String())
	}
	if !strings.Contains(stderr.String(), "is live in keyslot") {
		t.Errorf("stderr = %q, want it to say the key is live in its keyslot", stderr.String())
	}
}

// TestSaveRecoveryKeyRemovesAPartialFile: the comment lines are written
// before the key, so a destroyed key fails the save after the file exists;
// the file must not be left behind to block the next try.
func TestSaveRecoveryKeyRemovesAPartialFile(t *testing.T) {
	rk, err := luks2.NewRecoveryKey()
	if err != nil {
		t.Fatalf("NewRecoveryKey: %v", err)
	}
	rk.Destroy()
	outputPath := filepath.Join(t.TempDir(), "key.txt")
	if err := saveRecoveryKey(outputPath, rk, recoveryFileMeta{}); err == nil {
		t.Fatal("saveRecoveryKey: want an error for a destroyed key")
	}
	if _, err := os.Lstat(outputPath); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Lstat(%s) = %v, want the partial file removed", outputPath, err)
	}
}

// TestSaveRecoveryKeyLeavesAnExistingFile: a path this call did not create
// is refused and kept.
func TestSaveRecoveryKeyLeavesAnExistingFile(t *testing.T) {
	rk, err := luks2.NewRecoveryKey()
	if err != nil {
		t.Fatalf("NewRecoveryKey: %v", err)
	}
	t.Cleanup(rk.Destroy)
	outputPath, before := existingKeyFile(t)
	if err := saveRecoveryKey(outputPath, rk, recoveryFileMeta{}); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("saveRecoveryKey = %v, want fs.ErrExist", err)
	}
	assertFileBytes(t, outputPath, before)
}

func TestRunTokenCountOnNonLUKSDevice(t *testing.T) {
	path := newPlainImage(t, "token-count-plain.img")
	e, _, _, _, _ := newTestEnv(&bytes.Buffer{})
	if err := runTokenCount(context.Background(), e, []string{path}); err == nil {
		t.Fatal("runTokenCount: want an error for a non-LUKS2 device")
	}
}

func TestRunTokenShowOnNonLUKSDevice(t *testing.T) {
	path := newPlainImage(t, "token-show-plain.img")
	e, _, _, _, _ := newTestEnv(&bytes.Buffer{})
	if err := runTokenShow(context.Background(), e, []string{path, "0"}); err == nil {
		t.Fatal("runTokenShow: want an error for a non-LUKS2 device")
	}
}

func TestRunRecoveryVerifyBadFile(t *testing.T) {
	path := newTestVolumeImage(t, "recovery-verify-badfile.img")
	e, _, _, _, _ := newTestEnv(&bytes.Buffer{})
	err := runRecoveryVerify(context.Background(), e, []string{"--recovery-file", filepath.Join(t.TempDir(), "nope"), path})
	if err == nil {
		t.Fatal("runRecoveryVerify: want an error for a missing --recovery-file")
	}
}

func TestUnshownRecoveryKeyRollbackFailure(t *testing.T) {
	path := newTestVolumeImage(t, "unshown-recovery-fail.img")
	ctx := context.Background()

	v, err := luks2.Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	pass := newTestPassphraseEnclave(t)
	defer pass.Destroy()
	key, err := v.Unlock(ctx, pass)
	if err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	defer key.Destroy()
	rk, err := luks2.NewRecoveryKey()
	if err != nil {
		t.Fatalf("NewRecoveryKey: %v", err)
	}
	defer rk.Destroy()
	enrollment, err := v.AddRecoveryKey(ctx, key, rk, luks2.KeyslotParams{Priority: luks2.PriorityNormal, KDF: fastKDF})
	if err != nil {
		t.Fatalf("AddRecoveryKey: %v", err)
	}

	// Closing the volume first makes the rollback's own RemoveKeyslot
	// fail (ErrClosed), covering unshownRecoveryKey's own failure path.
	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	e, _, _, _, stderr := newTestEnv(&bytes.Buffer{})
	if got := unshownRecoveryKey(ctx, e, v, path, enrollment, errSentinel); got != errSentinel {
		t.Errorf("unshownRecoveryKey = %v, want the cause back", got)
	}
	if stderr.Len() == 0 {
		t.Error("stderr should warn that the rollback itself failed")
	}
}
