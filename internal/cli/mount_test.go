// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/pkg/filesystem"
)

func TestRunMountDetectsAndMounts(t *testing.T) {
	target := filepath.Join(t.TempDir(), "mnt")
	e, act, mnt, stdout, _ := newTestEnv(&bytes.Buffer{})
	act.mapping = mapping{name: "myvolume"}
	mnt.detected = filesystem.Ext4

	if err := runMount(context.Background(), e, []string{"myvolume", target}); err != nil {
		t.Fatalf("runMount: %v", err)
	}
	if len(mnt.mountCalls) != 1 {
		t.Fatalf("mountCalls = %d, want 1", len(mnt.mountCalls))
	}
	got := mnt.mountCalls[0]
	if got.Source != "/dev/mapper/myvolume" {
		t.Errorf("Source = %q, want /dev/mapper/myvolume", got.Source)
	}
	if got.Target != target {
		t.Errorf("Target = %q, want %q", got.Target, target)
	}
	if got.Type != filesystem.Ext4 {
		t.Errorf("Type = %q, want ext4", got.Type)
	}
	if !strings.Contains(stdout.String(), "Mounted") {
		t.Errorf("stdout = %q, want it to report success", stdout.String())
	}
}

func TestRunMountExplicitType(t *testing.T) {
	target := filepath.Join(t.TempDir(), "mnt")
	e, act, mnt, _, _ := newTestEnv(&bytes.Buffer{})
	act.mapping = mapping{name: "myvolume"}

	if err := runMount(context.Background(), e, []string{"--type", "xfs", "myvolume", target}); err != nil {
		t.Fatalf("runMount: %v", err)
	}
	if mnt.mountCalls[0].Type != filesystem.XFS {
		t.Errorf("Type = %q, want xfs", mnt.mountCalls[0].Type)
	}
}

// A type option with no value is named as it was typed.
func TestMountTypeWithoutAValueNamesTheOptionTyped(t *testing.T) {
	for _, option := range []string{"-t", "--type"} {
		e, _, _, _, stderr := newTestEnv(&bytes.Buffer{})
		if code := dispatch(context.Background(), e, []string{"luks2", "mount", option}); code != 1 {
			t.Errorf("mount %s: exit status = %d, want 1", option, code)
		}
		if want := "usage: mount: " + option + " requires a value"; !strings.Contains(stderr.String(), want) {
			t.Errorf("mount %s: stderr = %q, want %q", option, stderr.String(), want)
		}
	}
}

// TestRunMountDefaultsToNosuidNodev is S3: a filesystem on an encrypted volume
// is untrusted content, so setuid files and device nodes on it are inert
// unless the operator opts in.
func TestRunMountDefaultsToNosuidNodev(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want uintptr
	}{
		{nil, unix.MS_NOSUID | unix.MS_NODEV},
		{[]string{"--allow-suid"}, unix.MS_NODEV},
		{[]string{"--allow-dev"}, unix.MS_NOSUID},
		{[]string{"--allow-suid", "--allow-dev"}, 0},
	} {
		e, act, mnt, _, _ := newTestEnv(&bytes.Buffer{})
		act.mapping = mapping{name: "myvolume"}
		mnt.detected = filesystem.Ext4

		args := append(tc.args, "myvolume", filepath.Join(t.TempDir(), "mnt"))
		if err := runMount(context.Background(), e, args); err != nil {
			t.Fatalf("runMount %v: %v", tc.args, err)
		}
		if got := mnt.mountCalls[0].Flags; got != tc.want {
			t.Errorf("runMount %v: Flags = %#x, want %#x", tc.args, got, tc.want)
		}
	}
}

// TestRunMountMakesTheTargetAbsolute is S3: a relative mount point is
// resolved against the working directory once, before anything uses it.
func TestRunMountMakesTheTargetAbsolute(t *testing.T) {
	t.Chdir(t.TempDir())
	e, act, mnt, _, _ := newTestEnv(&bytes.Buffer{})
	act.mapping = mapping{name: "myvolume"}
	mnt.detected = filesystem.Ext4

	if err := runMount(context.Background(), e, []string{"myvolume", "./a/../mnt"}); err != nil {
		t.Fatalf("runMount: %v", err)
	}
	got := mnt.mountCalls[0].Target
	if !filepath.IsAbs(got) || filepath.Base(got) != "mnt" || strings.Contains(got, "..") {
		t.Errorf("Target = %q, want a clean absolute path ending in mnt", got)
	}
}

func TestRunMountRefusesAnAlreadyMountedTarget(t *testing.T) {
	target := filepath.Join(t.TempDir(), "mnt")
	e, _, mnt, _, _ := newTestEnv(&bytes.Buffer{})
	mnt.mounted = true

	if err := runMount(context.Background(), e, []string{"myvolume", target}); err == nil {
		t.Fatal("runMount: want an error when the target is already mounted")
	}
	if len(mnt.mountCalls) != 0 {
		t.Error("mount should not have been called")
	}
}

func TestRunMountLookupFailurePropagates(t *testing.T) {
	e, act, _, _, _ := newTestEnv(&bytes.Buffer{})
	act.lookupErr = errors.New("no such mapping")

	if err := runMount(context.Background(), e, []string{"myvolume", "/mnt/x"}); err == nil {
		t.Fatal("runMount: want the lookup error")
	}
}

func TestRunUnmount(t *testing.T) {
	e, _, mnt, stdout, _ := newTestEnv(&bytes.Buffer{})
	mnt.mounted = true

	if err := runUnmount(context.Background(), e, []string{"/mnt/x"}); err != nil {
		t.Fatalf("runUnmount: %v", err)
	}
	if len(mnt.unmountCalls) != 1 || mnt.unmountCalls[0] != "/mnt/x" {
		t.Errorf("unmountCalls = %v, want [/mnt/x]", mnt.unmountCalls)
	}
	if !strings.Contains(stdout.String(), "Unmounted") {
		t.Errorf("stdout = %q, want it to report success", stdout.String())
	}
}

// TestRunUnmountMakesTheTargetAbsolute: unmount resolves its mountpoint as
// mount does, so the spelling that mounted a filesystem also unmounts it.
func TestRunUnmountMakesTheTargetAbsolute(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	want := filepath.Join(wd, "mnt")

	for _, arg := range []string{"./a/../mnt", "mnt/", want + "/"} {
		e, _, mnt, _, _ := newTestEnv(&bytes.Buffer{})
		mnt.mounted = true
		if err := runUnmount(context.Background(), e, []string{arg}); err != nil {
			t.Fatalf("runUnmount %q: %v", arg, err)
		}
		if len(mnt.unmountCalls) != 1 || mnt.unmountCalls[0] != want {
			t.Errorf("runUnmount %q: unmountCalls = %v, want [%s]", arg, mnt.unmountCalls, want)
		}
	}
}

// TestRunUnmountRefusesAnEmptyPath: an empty argument names no mountpoint,
// and must not resolve to the working directory.
func TestRunUnmountRefusesAnEmptyPath(t *testing.T) {
	e, _, mnt, _, _ := newTestEnv(&bytes.Buffer{})
	mnt.mounted = true

	var usage *UsageError
	if err := runUnmount(context.Background(), e, []string{""}); !errors.As(err, &usage) {
		t.Fatalf("runUnmount: got %v, want a *UsageError", err)
	}
	if len(mnt.unmountCalls) != 0 {
		t.Error("unmount should not have been called")
	}
}

// An option given where unmount expects its mountpoint is a usage error,
// reported before the mounts are read, even if a file has that name.
func TestRunUnmountRefusesAnOptionAsTheMountpoint(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, option := range []string{"--x", "-x", "--x=y"} {
		if err := os.Mkdir(option, 0o700); err != nil {
			t.Fatalf("Mkdir: %v", err)
		}
		for _, args := range [][]string{{option, "/mnt/x"}, {option}} {
			e, _, mnt, stdout, stderr := newTestEnv(&bytes.Buffer{})
			mnt.mounted = true
			line := append([]string{"luks2", "unmount"}, args...)
			if code := dispatch(context.Background(), e, line); code != 1 {
				t.Errorf("%q: exit status = %d, want 1", line, code)
			}
			if want := "usage: unmount: unknown option " + option + "\n"; stderr.String() != want {
				t.Errorf("%q: stderr = %q, want %q", line, stderr.String(), want)
			}
			if stdout.Len() != 0 {
				t.Errorf("%q: stdout = %q, want none", line, stdout.String())
			}
			if len(mnt.unmountCalls) != 0 {
				t.Errorf("%q: unmountCalls = %v, want none", line, mnt.unmountCalls)
			}
		}
	}
}

// A mountpoint whose name starts with a dash is given as ./-name, and an
// option after the mountpoint is ignored.
func TestRunUnmountTakesADashNameWithADirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	e, _, mnt, _, _ := newTestEnv(&bytes.Buffer{})
	mnt.mounted = true
	if err := runUnmount(context.Background(), e, []string{"./-mnt", "--x"}); err != nil {
		t.Fatalf("runUnmount: %v", err)
	}
	if want := filepath.Join(wd, "-mnt"); len(mnt.unmountCalls) != 1 || mnt.unmountCalls[0] != want {
		t.Errorf("unmountCalls = %v, want [%s]", mnt.unmountCalls, want)
	}
}

// TestRunUnmountRefusesWhenNotMounted also locks docs/volumes/cli.md's
// "Not mounted" text, which the pre-rewrite CLI printed on stderr for this
// refusal.
func TestRunUnmountRefusesWhenNotMounted(t *testing.T) {
	e, _, mnt, _, stderr := newTestEnv(&bytes.Buffer{})
	mnt.mounted = false

	if err := runUnmount(context.Background(), e, []string{"/mnt/x"}); err == nil {
		t.Fatal("runUnmount: want an error when the target is not mounted")
	}
	if len(mnt.unmountCalls) != 0 {
		t.Error("unmount should not have been called")
	}
	if !strings.Contains(stderr.String(), "Not mounted") {
		t.Errorf("stderr = %q, want it to report 'Not mounted'", stderr.String())
	}
}

// symlinkedMountpoint returns a directory and a symlink to it.
func symlinkedMountpoint(t *testing.T) (dir, link string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir, link = filepath.Join(root, "mnt"), filepath.Join(root, "link")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	return dir, link
}

// TestRunMountRefusesAMountedTargetThroughASymlink: the mount table lists the
// resolved path, so a symlink to a mount point must not stack a second mount.
func TestRunMountRefusesAMountedTargetThroughASymlink(t *testing.T) {
	dir, link := symlinkedMountpoint(t)
	e, act, mnt, _, _ := newTestEnv(&bytes.Buffer{})
	act.mapping = mapping{name: "myvolume"}
	mnt.detected = filesystem.Ext4
	mnt.mountTable = []string{dir}

	var usage *UsageError
	if err := runMount(context.Background(), e, []string{"myvolume", link}); !errors.As(err, &usage) {
		t.Errorf("runMount = %v, want a *UsageError for a mounted target", err)
	}
	if len(mnt.mountCalls) != 0 {
		t.Errorf("mountCalls = %v, want none", mnt.mountCalls)
	}
}

// TestRunUnmountThroughASymlink: the symlink names the mount its directory carries.
func TestRunUnmountThroughASymlink(t *testing.T) {
	dir, link := symlinkedMountpoint(t)
	e, _, mnt, _, _ := newTestEnv(&bytes.Buffer{})
	mnt.mountTable = []string{dir}

	if err := runUnmount(context.Background(), e, []string{link}); err != nil {
		t.Fatalf("runUnmount: %v", err)
	}
	if len(mnt.unmountCalls) != 1 || mnt.unmountCalls[0] != dir {
		t.Errorf("unmountCalls = %v, want [%s]", mnt.unmountCalls, dir)
	}
}

// TestRunMountDanglingSymlinkKeepsItsError: a target that does not resolve is
// used as given, and creating it fails as it did before.
func TestRunMountDanglingSymlinkKeepsItsError(t *testing.T) {
	dir, link := symlinkedMountpoint(t)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	e, act, mnt, _, _ := newTestEnv(&bytes.Buffer{})
	act.mapping = mapping{name: "myvolume"}
	mnt.detected = filesystem.Ext4

	if err := runMount(context.Background(), e, []string{"myvolume", link}); !errors.Is(err, os.ErrExist) {
		t.Errorf("runMount = %v, want the mkdir error for the symlink", err)
	}
	if len(mnt.mountCalls) != 0 {
		t.Errorf("mountCalls = %v, want none", mnt.mountCalls)
	}
}
