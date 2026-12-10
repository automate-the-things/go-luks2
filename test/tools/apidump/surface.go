// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// surfaceExt is the extension of a listing file in a surface directory.
const surfaceExt = ".tsv"

// ListingName is the listing file name, without its directory, that records
// the package at pkg, a slash-separated path relative to the package root:
// luks2.tsv for luks2, a-b.tsv for a nested a/b.
func ListingName(pkg string) string {
	return strings.ReplaceAll(pkg, "/", "-") + surfaceExt
}

// ReadSurface reads every listing file in dir, keyed by file name. A listing
// has the line format Dump writes.
func ReadSurface(dir string) (map[string][]Entry, error) {
	files, err := os.ReadDir(dir) // #nosec G304 G703 -- a listing directory the operator names on the command line
	if err != nil {
		return nil, fmt.Errorf("read surface: %w", err)
	}
	out := map[string][]Entry{}
	for _, f := range files {
		if f.IsDir() || filepath.Ext(f.Name()) != surfaceExt {
			continue
		}
		entries, err := ReadDump(filepath.Join(dir, f.Name()))
		if err != nil {
			return nil, err
		}
		out[f.Name()] = entries
	}
	return out, nil
}

// CheckSurface compares the exported API of every package, as DumpTree
// returns it, to the listing recorded for it, as ReadSurface returns it. It
// fails, naming every problem, when a package has no listing, a listing names
// no package, a listed line is gone from the API (an incompatible change) or
// an API line is not listed (an addition to record). The file column is
// ignored: a declaration moving between files is not an API change.
func CheckSurface(apis, listings map[string][]Entry) error {
	var problems []string
	listed := map[string]bool{}
	for pkg, current := range apis {
		name := ListingName(pkg)
		listed[name] = true
		base, ok := listings[name]
		if !ok {
			problems = append(problems, fmt.Sprintf("no listing %s (record it: make api-baseline): %s", name, pkg))
			continue
		}
		removed, added := Diff(base, current)
		for _, e := range removed {
			problems = append(problems, fmt.Sprintf("removed (incompatible): %s: %s", pkg, e))
		}
		for _, e := range added {
			problems = append(problems, fmt.Sprintf("added (record it: make api-baseline): %s: %s", pkg, e))
		}
	}
	for name := range listings {
		if !listed[name] {
			problems = append(problems, "listing names no package (remove it): "+name)
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("%w:\n  %s", ErrSurfaceChanged, strings.Join(problems, "\n  "))
	}
	return nil
}
