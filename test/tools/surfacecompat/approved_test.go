// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// entry is a complete entry for the break change in surface.
func entry(surface, change string) Approved {
	return Approved{
		Surface:     surface,
		Change:      change,
		Release:     "1.1.0",
		Reason:      "no compatible fix exists",
		Replacement: "OpenVolume",
		Approval:    "#1",
	}
}

// approvedTree records surfaces as release 1.0.0, writes list as the approved
// breaks, and applies edit to the files as recording them again would.
func approvedTree(t *testing.T, frozen bool, list any, edit func(map[string]string)) map[string]string {
	t.Helper()
	files := surfaces()
	rec, err := Collect(tree(files))
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	rec.Release = "1.0.0"
	for name, v := range map[string]any{
		releasedFile: rec,
		breaksFile:   map[string]any{"frozen": frozen, "breaks": list, "released": []any{}},
	} {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		files[name] = string(data)
	}
	edit(files)
	return files
}

// unchanged is an edit that leaves the surfaces as the release had them.
func unchanged(map[string]string) {}

func removeOpen(t *testing.T) func(map[string]string) {
	t.Helper()
	return replace(t, apiFile, "func\tOpen\tvolume.go\n", "")
}

const openRemoved = "removed: func Open"

func TestApprovedBreakAcceptsItsChange(t *testing.T) {
	was, now := sumOf(t, surfaces()[tokenFile]), sumOf(t, "other")
	for name, tc := range map[string]struct {
		edit  func(map[string]string)
		entry Approved
	}{
		"removed line": {removeOpen(t), entry(apiFile, openRemoved)},
		"changed line": {
			replace(t, cliListing, "int\t-1", "int\t0"),
			entry(cliListing, "changed: flag open --slot int -1 => flag open --slot int 0"),
		},
		"rewritten golden": {
			replace(t, tokenFile, surfaces()[tokenFile], "other"),
			entry(tokenFile, "rewritten: sha256 "+was+" => "+now),
		},
		"removed volume": {remove(volumeFile), entry(volumeFile, "removed")},
	} {
		_, _, err := CheckApproved(tree(approvedTree(t, true, []Approved{}, tc.edit)))
		wantBreak(t, err, tc.entry.change().String())

		list := []Approved{tc.entry}
		release, approved, err := CheckApproved(tree(approvedTree(t, true, list, tc.edit)))
		if err != nil || release != "1.0.0" || !slices.Equal(approved, list) {
			t.Errorf("%s: got %q, %v, %v; want the break accepted", name, release, approved, err)
		}
	}
}

func TestApprovedBreakAcceptsNoOtherChange(t *testing.T) {
	list := []Approved{entry(apiFile, openRemoved)}
	both := func(files map[string]string) {
		removeOpen(t)(files)
		replace(t, cliListing, "verb\topen\n", "")(files)
	}
	_, _, err := CheckApproved(tree(approvedTree(t, true, list, both)))
	wantBreak(t, err, cliListing+": removed: verb open")

	// The approved rewrite of a golden does not cover a different rewrite.
	was := surfaces()[tokenFile]
	list = []Approved{entry(tokenFile, "rewritten: sha256 "+sumOf(t, was)+" => "+sumOf(t, "other"))}
	_, _, err = CheckApproved(tree(approvedTree(t, true, list, replace(t, tokenFile, was, "another"))))
	if !errors.Is(err, ErrBroken) || !errors.Is(err, ErrUnmatched) {
		t.Errorf("another rewrite: got %v, want ErrBroken and ErrUnmatched", err)
	}

	// Nor does the same change in another surface.
	list = []Approved{entry(tokenFile, "removed")}
	_, _, err = CheckApproved(tree(approvedTree(t, true, list, remove(volumeFile))))
	if !errors.Is(err, ErrBroken) || !errors.Is(err, ErrUnmatched) {
		t.Errorf("another surface: got %v, want ErrBroken and ErrUnmatched", err)
	}
}

func TestApprovedBreakWithoutADifferenceFails(t *testing.T) {
	used, unused := entry(apiFile, openRemoved), entry(cliListing, "removed: verb open")
	for name, tc := range map[string]struct {
		frozen bool
		list   []Approved
		edit   func(map[string]string)
	}{
		"no difference":      {true, []Approved{unused}, unchanged},
		"beside a used one":  {true, []Approved{used, unused}, removeOpen(t)},
		"before the freeze":  {false, []Approved{unused}, unchanged},
		"unfrozen and broke": {false, []Approved{unused}, replace(t, cliListing, "verb\topen\n", "")},
	} {
		_, _, err := CheckApproved(tree(approvedTree(t, tc.frozen, tc.list, tc.edit)))
		if !errors.Is(err, ErrUnmatched) || errors.Is(err, ErrBroken) {
			t.Errorf("%s: got %v, want ErrUnmatched alone", name, err)
			continue
		}
		if got := strings.Split(err.Error(), "\n  ")[1:]; !slices.Equal(got, []string{unused.change().String()}) {
			t.Errorf("%s: names %q, want the unused entry", name, got)
		}
	}
}

func TestApprovedBreakWithAMissingFieldFails(t *testing.T) {
	complete := func() map[string]any {
		return map[string]any{
			"surface": apiFile, "change": openRemoved, "release": "1.1.0",
			"reason": "r", "replacement": "OpenVolume", "approval": "#1",
		}
	}
	check := func(list ...any) error {
		_, _, err := CheckApproved(tree(approvedTree(t, true, list, removeOpen(t))))
		return err
	}
	if err := check(complete()); err != nil {
		t.Fatalf("complete entry: %v", err)
	}
	for field := range complete() {
		absent, blank := complete(), complete()
		delete(absent, field)
		blank[field] = " "
		for _, e := range []any{absent, blank} {
			err := check(e)
			if !errors.Is(err, ErrMalformed) || !strings.HasSuffix(err.Error(), "break 1 has no "+field) {
				t.Errorf("%s: got %v, want ErrMalformed naming the field", field, err)
			}
		}
	}
	extra := complete()
	extra["approver"] = "a"
	for name, list := range map[string][]any{
		"unknown field": {extra},
		"not an object": {"text"},
		"null":          {nil},
		"listed twice":  {complete(), complete()},
	} {
		if err := check(list...); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: got %v, want ErrMalformed", name, err)
		}
	}
}

func TestApprovedBreakOfAnUnknownSurfaceFails(t *testing.T) {
	for _, surface := range []string{"README.md", textFile, apiDir + "/other.tsv"} {
		list := []Approved{entry(apiFile, openRemoved), entry(surface, openRemoved)}
		_, _, err := CheckApproved(tree(approvedTree(t, true, list, removeOpen(t))))
		if !errors.Is(err, ErrUnknownSurface) || !strings.HasSuffix(err.Error(), "\n  "+surface) {
			t.Errorf("%s: got %v, want ErrUnknownSurface naming it", surface, err)
		}
	}
}

func TestRunReportsApprovedBreaks(t *testing.T) {
	for name, tc := range map[string]struct {
		list   []Approved
		edit   func(map[string]string)
		status int
		want   string
	}{
		"approved":  {[]Approved{entry(apiFile, openRemoved)}, removeOpen(t), 0, "approved (#1): " + apiFile + ": " + openRemoved},
		"unmatched": {[]Approved{entry(apiFile, openRemoved)}, unchanged, 1, ErrUnmatched.Error()},
		"no record": {nil, remove(releasedFile), 1, ErrNoRecord.Error()},
	} {
		dir := t.TempDir()
		for file, data := range approvedTree(t, true, tc.list, tc.edit) {
			file = filepath.Join(dir, filepath.FromSlash(file))
			if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var out bytes.Buffer
		if got := run([]string{dir}, &out, &out); got != tc.status || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%s: exit %d, output %q; want exit %d and %q", name, got, out.String(), tc.status, tc.want)
		}
	}
}
