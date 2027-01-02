// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const changelogOf100 = "# Changelog\n\n## [Unreleased]\n\n## [1.0.0] - 2026-01-01\n\n- entry\n"

// onDisk writes files below a new directory and returns it.
func onDisk(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// releaseTree is approvedTree on disk, with the changelog of release 1.0.0.
func releaseTree(t *testing.T, frozen bool, list any, edit func(map[string]string)) string {
	t.Helper()
	files := approvedTree(t, frozen, list, edit)
	files[changelogFile] = changelogOf100
	return onDisk(t, files)
}

// stateOf returns the two files a release writes.
func stateOf(t *testing.T, dir string) (breaks, released string) {
	t.Helper()
	out := make([]string, 2)
	for i, name := range []string{breaksFile, releasedFile} {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))) // #nosec G304 -- a fixture path
		if err != nil {
			t.Fatal(err)
		}
		out[i] = string(data)
	}
	return out[0], out[1]
}

// decode reads the JSON file at name in dir as the command does.
func decode(t *testing.T, dir, name string, v any) {
	t.Helper()
	if err := readJSON(os.DirFS(dir), name, v); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseMovesItsEntries(t *testing.T) {
	first, second := entry(apiFile, openRemoved), entry(volumeFile, "removed")
	second.Release = "v1.1.0"
	edit := func(files map[string]string) {
		removeOpen(t)(files)
		delete(files, volumeFile)
		files[breaksFile] = strings.Replace(files[breaksFile], `"released":[]`, `"released":[{"surface":"earlier"}]`, 1)
	}
	dir := releaseTree(t, true, []Approved{first, second}, edit)
	if _, err := Release(dir, "1.1.0"); err != nil {
		t.Fatal(err)
	}

	var list approvals
	decode(t, dir, breaksFile, &list)
	if list.Frozen == nil || !*list.Frozen {
		t.Error("the release changed the freeze")
	}
	if list.Breaks == nil || len(list.Breaks) != 0 {
		t.Errorf("breaks = %s, want an empty list", list.Breaks)
	}
	if len(list.Released) != 3 {
		t.Fatalf("released holds %d entries, want the earlier one and the two moved", len(list.Released))
	}
	for i, want := range []Approved{{Surface: "earlier"}, first, second} {
		var got Approved
		if err := json.Unmarshal(list.Released[i], &got); err != nil || got != want {
			t.Errorf("released %d = %+v, %v; want %+v", i, got, err, want)
		}
	}

	// A tree that is not frozen stays so, and has nothing to move.
	dir = releaseTree(t, false, nil, unchanged)
	if _, err := Release(dir, "1.1.0"); err != nil {
		t.Fatal(err)
	}
	want := "{\n  \"frozen\": false,\n  \"breaks\": [],\n  \"released\": []\n}\n"
	if got, _ := stateOf(t, dir); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestReleaseWritesTheRecord(t *testing.T) {
	dir := releaseTree(t, true, []Approved{entry(apiFile, openRemoved)}, removeOpen(t))
	if _, err := Release(dir, "v1.1.0"); err != nil {
		t.Fatal(err)
	}
	want, err := Collect(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	var got Record
	decode(t, dir, releasedFile, &got)
	if got.Release != "1.1.0" || !maps.EqualFunc(got.Listings, want.Listings, slices.Equal) || !maps.Equal(got.Goldens, want.Goldens) {
		t.Errorf("got %+v, want the surfaces of the tree as 1.1.0", got)
	}

	// With the release's section in the changelog the tree passes, and the
	// break is over.
	changelog := strings.Replace(changelogOf100, "## [1.0.0]", "## [1.1.0] - 2026-02-01\n\n## [1.0.0]", 1)
	if err := os.WriteFile(filepath.Join(dir, changelogFile), []byte(changelog), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if status := run([]string{dir}, &out, &out); status != 0 || !strings.Contains(out.String(), "holds what 1.1.0 had\n") {
		t.Errorf("after the release: exit %d, output %q", status, out.String())
	}

	// The committed record has the form a release writes.
	var committed Record
	decode(t, moduleRoot, releasedFile, &committed)
	data, err := encode(committed)
	if err != nil {
		t.Fatal(err)
	}
	if _, file := stateOf(t, moduleRoot); string(data) != file {
		t.Error("writing the committed record again changes its form")
	}
}

func TestReleaseNotesNameTheBreakTheReasonAndTheReplacement(t *testing.T) {
	first, second := entry(apiFile, openRemoved), entry(volumeFile, "removed")
	first.Reason = "It leaked\n\n## [9.9.9]\na key."
	dir := releaseTree(t, true, []Approved{first, second}, func(files map[string]string) {
		removeOpen(t)(files)
		delete(files, volumeFile)
	})
	var out, errOut bytes.Buffer
	if status := run([]string{"release", "1.1.0", dir}, &out, &errOut); status != 0 {
		t.Fatalf("exit %d: %s", status, errOut.String())
	}
	want := "### Changed — BREAKING: approved breaks of the public surfaces\n\n" +
		"- **public-surface-stability**: `" + apiFile + "`: `removed: func Open`. " +
		"Reason: It leaked ## [9.9.9] a key. Use instead: OpenVolume. Approval: #1.\n" +
		"- **public-surface-stability**: `" + volumeFile + "`: `removed`. " +
		"Reason: no compatible fix exists. Use instead: OpenVolume. Approval: #1.\n"
	if out.String() != want {
		t.Errorf("got\n%s\nwant\n%s", out.String(), want)
	}

	out.Reset()
	dir = releaseTree(t, true, []Approved{}, unchanged)
	if status := run([]string{"release", "1.1.0", dir}, &out, &out); status != 0 || out.Len() != 0 {
		t.Errorf("no entry: exit %d, output %q; want no notes", status, out.String())
	}

	for text, want := range map[string]string{
		"a":      "`a`",
		"a `b`":  "`` a `b` ``",
		"a ``b.": "```a ``b.```",
	} {
		if got := codeSpan(text); got != want {
			t.Errorf("codeSpan(%q) = %q, want %q", text, got, want)
		}
	}
}

func TestReleaseRecordOfAnotherVersionFails(t *testing.T) {
	newer := strings.Replace(changelogOf100, "## [1.0.0]", "## [1.1.0] - 2026-02-01\n\n## [1.0.0]", 1)
	for name, tc := range map[string]struct {
		changelog string
		status    int
	}{
		"newest section": {changelogOf100, 0},
		"older section":  {newer, 1},
		"no section":     {"# Changelog\n\n## [Unreleased]\n", 1},
	} {
		dir := releaseTree(t, true, []Approved{}, unchanged)
		if err := os.WriteFile(filepath.Join(dir, changelogFile), []byte(tc.changelog), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{dir}, {"release", "1.2.0", dir}} {
			var out bytes.Buffer
			status := run(args, &out, &out)
			if status != tc.status || strings.Contains(out.String(), ErrOtherRecord.Error()) != (tc.status == 1) {
				t.Errorf("%s: %s: exit %d, output %q; want exit %d", name, args[0], status, out.String(), tc.status)
			}
		}
	}
}

// TestReleaseRefusalWritesNothing: a break no entry names, an entry of another
// release and a version no release target takes leave the tree as it was.
func TestReleaseRefusalWritesNothing(t *testing.T) {
	approved := []Approved{entry(apiFile, openRemoved)}
	for name, tc := range map[string]struct {
		frozen  bool
		list    []Approved
		version string
		want    error
	}{
		"unapproved break": {true, []Approved{}, "1.1.0", ErrBroken},
		"another release":  {true, approved, "1.1.0-rc.1", ErrOtherRelease},
		"not frozen":       {false, approved, "1.1.0", ErrUnmatched},
		"no version":       {true, approved, "", ErrUsage},
		"not a version":    {true, approved, "1.1", ErrUsage},
	} {
		dir := releaseTree(t, tc.frozen, tc.list, removeOpen(t))
		breaks, released := stateOf(t, dir)
		if notes, err := Release(dir, tc.version); !errors.Is(err, tc.want) || notes != "" {
			t.Errorf("%s: got %q, %v; want %v", name, notes, err, tc.want)
		}
		if b, r := stateOf(t, dir); b != breaks || r != released {
			t.Errorf("%s: the refusal wrote the tree", name)
		}
	}
	for _, args := range [][]string{{"release"}, {"release", "1.1.0", "a", "b"}, {"release", "1.1"}} {
		var out bytes.Buffer
		if status := run(args, &out, &out); status != 2 || !strings.Contains(out.String(), "surfacecompat release VERSION [ROOT]") {
			t.Errorf("%q: exit %d, output %q; want the usage and exit 2", args, status, out.String())
		}
	}
}
