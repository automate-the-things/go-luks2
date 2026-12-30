// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

func TestRunHeaderRestoreRefusesAnIntactPrimary(t *testing.T) {
	path := newTestVolumeImage(t, "restore.img")
	e, _, _, _, _ := newTestEnv(bytes.NewBufferString("YES\n"))

	// A freshly formatted volume's primary is intact and not older than
	// its secondary, so a non-forced restore is refused as a rollback.
	err := runHeaderRestore(context.Background(), e, []string{path})
	if !errors.Is(err, luks2.ErrPrimaryHeaderCurrent) {
		t.Fatalf("runHeaderRestore error = %v, want ErrPrimaryHeaderCurrent", err)
	}
}

// TestRunHeaderRestoreRepairsAZeroedPrimary: with the primary's binary
// header zeroed, a restore without --force rewrites it from the secondary,
// the volume unlocks, and both copies agree.
func TestRunHeaderRestoreRepairsAZeroedPrimary(t *testing.T) {
	path := newTestVolumeImage(t, "restore-zeroed.img")
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- path is under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(make([]byte, 4096), 0); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	e, _, _, stdout, _ := newTestEnv(bytes.NewBufferString("YES\n"))
	if err := runHeaderRestore(context.Background(), e, []string{path}); err != nil {
		t.Fatalf("runHeaderRestore: %v", err)
	}
	if got := stdout.String(); !strings.Contains(got, "was restored") {
		t.Errorf("stdout = %q, want it to report success", got)
	}

	ctx := context.Background()
	v, err := luks2.Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = v.Close() }()
	pass := newTestPassphraseEnclave(t)
	defer pass.Destroy()
	key, err := v.Unlock(ctx, pass)
	if err != nil {
		t.Fatalf("Unlock after the restore: %v", err)
	}
	key.Destroy()

	primary, err := v.Header(ctx)
	if err != nil {
		t.Fatalf("Header: %v", err)
	}
	secondary, err := v.SecondaryHeader(ctx)
	if err != nil {
		t.Fatalf("SecondaryHeader: %v", err)
	}
	if primary.Offset() != 0 {
		t.Errorf("the primary copy reads at offset %d, want 0", primary.Offset())
	}
	if primary.UUID() != secondary.UUID() || primary.SequenceID() != secondary.SequenceID() || primary.Size() != secondary.Size() {
		t.Fatalf("copies disagree: primary %s seq %d size %d, secondary %s seq %d size %d",
			primary.UUID(), primary.SequenceID(), primary.Size(), secondary.UUID(), secondary.SequenceID(), secondary.Size())
	}
	image, err := os.ReadFile(path) // #nosec G304 -- path is under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	size := primary.Size()
	if !bytes.Equal(image[4096:size], image[size+4096:2*size]) {
		t.Error("the primary and secondary JSON areas differ after the restore")
	}
}

func TestRunHeaderRestoreForceSucceeds(t *testing.T) {
	path := newTestVolumeImage(t, "restore-force.img")
	e, _, _, stdout, _ := newTestEnv(bytes.NewBufferString("YES\n"))

	if err := runHeaderRestore(context.Background(), e, []string{"--force", path}); err != nil {
		t.Fatalf("runHeaderRestore --force: %v", err)
	}
	if got := stdout.String(); !strings.Contains(got, "was restored") {
		t.Errorf("stdout = %q, want it to report success", got)
	}
}

func TestRunHeaderRestoreCanceled(t *testing.T) {
	path := newTestVolumeImage(t, "restore-cancel.img")
	e, _, _, _, _ := newTestEnv(bytes.NewBufferString("no\n"))

	err := runHeaderRestore(context.Background(), e, []string{"--force", path})
	var ce *ConfirmationError
	if !errors.As(err, &ce) {
		t.Fatalf("runHeaderRestore error = %T, want *ConfirmationError", err)
	}
}

func TestRunHeaderRestoreBatchModeSkipsConfirmation(t *testing.T) {
	path := newTestVolumeImage(t, "restore-batch.img")
	e, _, _, _, _ := newTestEnv(&bytes.Buffer{})

	if err := runHeaderRestore(context.Background(), e, []string{"--force", "--batch-mode", path}); err != nil {
		t.Fatalf("runHeaderRestore: %v", err)
	}
}

func TestRunHeaderRestoreMissingArgs(t *testing.T) {
	e, _, _, _, _ := newTestEnv(bytes.NewBufferString("YES\n"))
	if err := runHeaderRestore(context.Background(), e, nil); err == nil {
		t.Fatal("runHeaderRestore: want a usage error with no arguments")
	}
}

func TestRunHeaderShow(t *testing.T) {
	path := newTestVolumeImage(t, "header-show.img")
	e, _, _, stdout, _ := newTestEnv(&bytes.Buffer{})

	if err := runHeaderShow(context.Background(), e, []string{path}); err != nil {
		t.Fatalf("runHeaderShow: %v", err)
	}
	out := stdout.String()
	for _, want := range []string{"Primary header:", "UUID:", "Header offset:  0", "Keyslots:       1"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout = %q, want it to contain %q", out, want)
		}
	}
}

func TestRunHeaderSecondary(t *testing.T) {
	path := newTestVolumeImage(t, "header-secondary.img")
	e, _, _, stdout, _ := newTestEnv(&bytes.Buffer{})

	if err := runHeaderSecondary(context.Background(), e, []string{path}); err != nil {
		t.Fatalf("runHeaderSecondary: %v", err)
	}
	out := stdout.String()
	if !strings.Contains(out, "Secondary header:") {
		t.Errorf("stdout = %q, want it to say Secondary header", out)
	}
	if strings.Contains(out, "Header offset:  0") {
		t.Errorf("stdout = %q, want a nonzero header offset for the secondary copy", out)
	}
}

// An option given where a device-only command expects its device is a usage
// error, not a path that does not exist.
func TestDeviceOnlyCommandsRefuseAnOption(t *testing.T) {
	path := newTestVolumeImage(t, "device-only-option.img")
	for _, verb := range []string{
		"header show", "header secondary", "token list", "token free", "token count", "keyslots",
	} {
		for _, option := range []string{"--foo", "-x", "--foo=bar"} {
			for _, args := range [][]string{{option, path}, {option}} {
				e, _, _, stdout, stderr := newTestEnv(&bytes.Buffer{})
				line := append(append([]string{"luks2"}, strings.Fields(verb)...), args...)
				if code := dispatch(context.Background(), e, line); code != 1 {
					t.Errorf("%q: exit status = %d, want 1", line, code)
				}
				if want := "usage: " + verb + ": unknown option " + option; !strings.Contains(stderr.String(), want) {
					t.Errorf("%q: stderr = %q, want %q", line, stderr.String(), want)
				}
				if stdout.Len() != 0 {
					t.Errorf("%q: stdout = %q, want none", line, stdout.String())
				}
			}
		}
	}
}

// TestRunHeaderShowLabelsTheCopyItShows: with the primary copy damaged,
// `header show` prints the secondary (the current copy), and must say so and
// give the secondary's offset rather than "Primary" and 0.
func TestRunHeaderShowLabelsTheCopyItShows(t *testing.T) {
	path := newTestVolumeImage(t, "header-show-secondary.img")

	// Byte 24 is in the primary's checksummed label, so the secondary becomes current.
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open image: %v", err)
	}
	if _, err := f.WriteAt([]byte{'X'}, 24); err != nil {
		_ = f.Close()
		t.Fatalf("damage the primary: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close image: %v", err)
	}

	e, _, _, stdout, stderr := newTestEnv(&bytes.Buffer{})
	if err := runHeaderShow(context.Background(), e, []string{path}); err != nil {
		t.Fatalf("runHeaderShow: %v", err)
	}
	out := stdout.String()
	if !strings.Contains(out, "Secondary header:") {
		t.Errorf("stdout = %q, want it labeled Secondary header", out)
	}
	if strings.Contains(out, "Primary header:") || strings.Contains(out, "Header offset:  0\n") {
		t.Errorf("stdout = %q, labels the secondary copy as the primary", out)
	}
	if !strings.Contains(stderr.String(), "showing the secondary") {
		t.Errorf("stderr = %q, want a note that the secondary is shown", stderr.String())
	}
}

// TestHeaderShowHelpNamesTheCurrentCopy: show prints the current copy, which
// can be the secondary.
func TestHeaderShowHelpNamesTheCurrentCopy(t *testing.T) {
	c := headerCommand()
	for _, text := range []string{c.usage, c.sub["show"].synopsis} {
		if strings.Contains(text, "Show the primary header") || !strings.Contains(text, "Show the current header copy") {
			t.Errorf("help = %q, want it to name the current header copy", text)
		}
	}
}
