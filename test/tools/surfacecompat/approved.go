// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
)

// Approved is one entry of the list of approved breaks: a break the project
// owner approved under the security rule. Every field is required.
type Approved struct {
	// Surface is the surface file the break is in.
	Surface string `json:"surface"`
	// Change is what the command prints for the break after the file's name.
	Change string `json:"change"`
	// Release is the version that ships the break.
	Release string `json:"release"`
	// Reason says why no compatible fix exists.
	Reason string `json:"reason"`
	// Replacement says what to use instead.
	Replacement string `json:"replacement"`
	// Approval is the reference of the approval.
	Approval string `json:"approval"`
}

// change is the break the entry names.
func (a Approved) change() Change { return Change{a.Surface, a.Change} }

// missing returns the names of the fields that hold nothing.
func (a Approved) missing() []string {
	var out []string
	for _, field := range []struct{ name, value string }{
		{"surface", a.Surface},
		{"change", a.Change},
		{"release", a.Release},
		{"reason", a.Reason},
		{"replacement", a.Replacement},
		{"approval", a.Approval},
	} {
		if strings.TrimSpace(field.value) == "" {
			out = append(out, field.name)
		}
	}
	return out
}

// readApproved reads the entries of the list of approved breaks. It refuses an
// entry with a missing or an unknown field, and a break that is named twice.
func readApproved(root fs.FS) ([]Approved, error) {
	var list approvals
	if err := readJSON(root, breaksFile, &list); err != nil {
		return nil, err
	}
	var out []Approved
	seen := map[Change]bool{}
	for i, raw := range list.Breaks {
		var entry Approved
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&entry); err != nil {
			return nil, fmt.Errorf("%w: %s: break %d: %w", ErrMalformed, breaksFile, i+1, err)
		}
		if missing := entry.missing(); len(missing) > 0 {
			return nil, fmt.Errorf("%w: %s: break %d has no %s", ErrMalformed, breaksFile, i+1, strings.Join(missing, ", "))
		}
		if seen[entry.change()] {
			return nil, fmt.Errorf("%w: %s: break %d is listed twice: %s", ErrMalformed, breaksFile, i+1, entry.change())
		}
		seen[entry.change()] = true
		out = append(out, entry)
	}
	return out, nil
}

// CheckApproved is Check with the list of approved breaks: it accepts a break
// an entry names, and no other. It returns the release it compared with, ""
// when the surfaces are not frozen, and the entries that accepted a break.
//
// An entry of a surface the release did not have is an error that wraps
// ErrUnknownSurface. One that names no break of the tree wraps ErrUnmatched,
// also when the surfaces are not frozen, so the list cannot be filled in
// advance.
func CheckApproved(root fs.FS) (string, []Approved, error) {
	entries, err := readApproved(root)
	if err != nil {
		return "", nil, err
	}
	release, err := Check(root)
	if err != nil && !errors.Is(err, ErrBroken) {
		return "", nil, err
	}
	if len(entries) == 0 {
		return release, nil, err
	}
	if err == nil && release == "" {
		return "", nil, unmatched(entries)
	}

	// Check has read and accepted the record and the tree.
	var released Record
	if err := readJSON(root, releasedFile, &released); err != nil {
		return "", nil, err
	}
	current, err := Collect(root)
	if err != nil {
		return "", nil, err
	}
	if err := knownSurfaces(entries, released); err != nil {
		return "", nil, err
	}
	approved, unused, broken := accept(entries, Compare(released, current))
	if err := errors.Join(breaks(released.Release, broken), unmatched(unused)); err != nil {
		return "", nil, err
	}
	return released.Release, approved, nil
}

// knownSurfaces returns an error for the entries of a surface the release did
// not have. Such a surface cannot break.
func knownSurfaces(entries []Approved, released Record) error {
	var unknown []string
	for _, e := range entries {
		_, isListing := released.Listings[e.Surface]
		_, isGolden := released.Goldens[e.Surface]
		if !isListing && !isGolden {
			unknown = append(unknown, e.Surface)
		}
	}
	return withLines(ErrUnknownSurface, unknown)
}

// accept splits the entries into those that name one of changes and those that
// name none, and returns the changes no entry names.
func accept(entries []Approved, changes []Change) (approved, unused []Approved, broken []Change) {
	found := map[Change]bool{}
	for _, c := range changes {
		found[c] = true
	}
	named := map[Change]bool{}
	for _, e := range entries {
		if !found[e.change()] {
			unused = append(unused, e)
			continue
		}
		named[e.change()] = true
		approved = append(approved, e)
	}
	for _, c := range changes {
		if !named[c] {
			broken = append(broken, c)
		}
	}
	return approved, unused, broken
}

// breaks returns the error for changes no entry accepts, nil when there is none.
func breaks(release string, changes []Change) error {
	lines := make([]string, len(changes))
	for i, c := range changes {
		lines[i] = c.String()
	}
	return withLines(fmt.Errorf("%w (%s)", ErrBroken, release), lines)
}

// unmatched returns the error for entries that name no break, nil when there
// is none.
func unmatched(entries []Approved) error {
	lines := make([]string, len(entries))
	for i, e := range entries {
		lines[i] = e.change().String()
	}
	return withLines(ErrUnmatched, lines)
}

// withLines returns err with each line below it, nil when there is no line.
func withLines(err error, lines []string) error {
	if len(lines) == 0 {
		return nil
	}
	return fmt.Errorf("%w:\n  %s", err, strings.Join(lines, "\n  "))
}
