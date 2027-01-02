// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
)

// The files the comparison reads, relative to the module root.
const (
	breaksFile   = "docs/public-surface-stability/approved-breaks.json"
	releasedFile = "docs/public-surface-stability/released.json"

	apiDir     = "test/tools/apidump/surface"
	cliDir     = "internal/cli/testdata/surface"
	cliListing = cliDir + "/luks2-cli.tsv"
	pkgDir     = "pkg"
)

// Record is what the public surfaces of one release held.
type Record struct {
	// Release is the version, as CHANGELOG.md heads its section.
	Release string `json:"release"`
	// Listings holds the lines of each listing by file path: an API listing
	// without its file column, the luks2 listing without its comments.
	Listings map[string][]string `json:"listings"`
	// Goldens holds the SHA-256 of each golden and release volume by file path.
	Goldens digests `json:"goldens"`
}

// digests maps a file path to the SHA-256 of the file, in hex. In JSON it is a
// sorted list of the lines sha256sum writes, "<sha256>  <path>": as a member,
// a path that names a token followed by its digest reads as a credential to a
// secret scanner.
type digests map[string]string

// MarshalJSON writes the lines in path order.
func (d digests) MarshalJSON() ([]byte, error) {
	lines := make([]string, 0, len(d))
	for _, name := range slices.Sorted(maps.Keys(d)) {
		lines = append(lines, d[name]+"  "+name)
	}
	return json.Marshal(lines)
}

// UnmarshalJSON reads the lines MarshalJSON writes. It refuses a line without
// a whole digest and a path, and a path named twice.
func (d *digests) UnmarshalJSON(data []byte) error {
	var lines []string
	if err := json.Unmarshal(data, &lines); err != nil {
		return err
	}
	out := digests{}
	for _, line := range lines {
		sum, name, ok := strings.Cut(line, "  ")
		raw, err := hex.DecodeString(sum)
		if !ok || err != nil || len(raw) != sha256.Size || name == "" {
			return fmt.Errorf("golden %q is not \"<sha256>  <path>\"", line)
		}
		if _, twice := out[name]; twice {
			return fmt.Errorf("golden %s is recorded twice", name)
		}
		out[name] = sum
	}
	*d = out
	return nil
}

// approvals is the list of approved breaks: whether the surfaces are frozen,
// the entries readApproved reads, and the entries of earlier releases, which
// accept no break.
type approvals struct {
	Frozen   *bool             `json:"frozen"`
	Breaks   []json.RawMessage `json:"breaks"`
	Released []json.RawMessage `json:"released"`
}

// Change is one break: the surface file it is in and what changed there.
type Change struct {
	Surface string
	Change  string
}

func (c Change) String() string { return c.Surface + ": " + c.Change }

// kind is how a surface file is compared.
type kind int

const (
	// notCompared is a file that is no surface, or text for people.
	notCompared kind = iota
	// listing is compared line by line: added lines pass.
	listing
	// golden is compared whole, by its SHA-256.
	golden
)

// classify says how the file at name, a slash-separated path relative to the
// module root, is compared.
func classify(name string) kind {
	dir, base := path.Split(name)
	parent := path.Base(path.Dir(name))
	switch {
	case strings.HasPrefix(name, apiDir+"/"), name == cliListing:
		return listing
	case strings.HasPrefix(name, cliDir+"/"):
		if strings.HasPrefix(base, "text-") && path.Ext(base) == ".golden" {
			return notCompared
		}
		return golden
	case strings.HasPrefix(name, pkgDir+"/") && strings.Contains(dir, "/testdata/") &&
		(parent == "tokens" || parent == "releases"):
		return golden
	}
	return notCompared
}

// Check compares the surfaces of the tree at root with its release record and
// returns the release it compared with, "" when the surfaces are not frozen.
// A break is an error that wraps ErrBroken and names every change.
func Check(root fs.FS) (string, error) {
	var list approvals
	if err := readJSON(root, breaksFile, &list); err != nil {
		return "", err
	}
	if list.Frozen == nil {
		return "", fmt.Errorf("%w: %s does not say whether the surfaces are frozen", ErrMalformed, breaksFile)
	}
	if !*list.Frozen {
		return "", nil
	}
	var released Record
	err := readJSON(root, releasedFile, &released)
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%w: %w", ErrNoRecord, err)
	}
	if err != nil {
		return "", err
	}
	if released.Release == "" || len(released.Listings) == 0 || len(released.Goldens) == 0 {
		return "", fmt.Errorf("%w: %s needs a release, its listings and its goldens", ErrMalformed, releasedFile)
	}
	current, err := Collect(root)
	if err != nil {
		return "", err
	}
	changes := Compare(released, current)
	if len(changes) == 0 {
		return released.Release, nil
	}
	lines := make([]string, len(changes))
	for i, c := range changes {
		lines[i] = c.String()
	}
	return "", fmt.Errorf("%w (%s):\n  %s", ErrBroken, released.Release, strings.Join(lines, "\n  "))
}

// readJSON decodes the one JSON value in the file at name into v. A member v
// does not have is an error, so a misspelled one is not passed over.
func readJSON(root fs.FS, name string, v any) error {
	data, err := fs.ReadFile(root, name)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrMalformed, name, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: %s: more than one JSON value", ErrMalformed, name)
	}
	return nil
}

// Collect reads every surface file of the tree at root. The record it returns
// names no release.
func Collect(root fs.FS) (Record, error) {
	rec := Record{Listings: map[string][]string{}, Goldens: digests{}}
	for _, dir := range []string{apiDir, cliDir, pkgDir} {
		err := fs.WalkDir(root, dir, func(name string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			how := classify(name)
			if d.IsDir() || how == notCompared {
				return nil
			}
			data, err := fs.ReadFile(root, name)
			if err != nil {
				return err
			}
			if how == golden {
				sum := sha256.Sum256(data)
				rec.Goldens[name] = hex.EncodeToString(sum[:])
				return nil
			}
			rec.Listings[name], err = listingLines(name, string(data))
			return err
		})
		if err != nil {
			return Record{}, fmt.Errorf("read the surfaces: %w", err)
		}
	}
	return rec, nil
}

// listingLines returns the facts of a listing. The file column of an API
// listing is left out: a declaration that moves between files breaks nothing.
func listingLines(name, data string) ([]string, error) {
	var out []string
	for i, line := range strings.Split(data, "\n") {
		if line == "" || name == cliListing && strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 2 || name != cliListing && len(cols) != 3 {
			return nil, fmt.Errorf("%w: %s line %d: %q", ErrMalformed, name, i+1, line)
		}
		if name != cliListing {
			line = cols[0] + "\t" + cols[1]
		}
		out = append(out, line)
	}
	return out, nil
}

// Compare returns every break of released in current, ordered by surface file
// and then as the release listed it. What only current has is an addition and
// is not reported.
func Compare(released, current Record) []Change {
	var out []Change
	for name, lines := range released.Listings {
		for _, change := range compareLines(name, lines, current.Listings[name]) {
			out = append(out, Change{name, change})
		}
	}
	for name, sum := range released.Goldens {
		switch now, ok := current.Goldens[name]; {
		case !ok:
			out = append(out, Change{name, "removed"})
		case now != sum:
			out = append(out, Change{name, "rewritten: sha256 " + sum + " => " + now})
		}
	}
	slices.SortStableFunc(out, func(a, b Change) int { return strings.Compare(a.Surface, b.Surface) })
	return out
}

// compareLines returns the change of every line of before that after no longer
// holds. A line that describes the same thing in after is named as what it
// changed to, so the change says exactly what the surface is now.
func compareLines(name string, before, after []string) []string {
	known := map[string]bool{}
	for _, line := range before {
		known[line] = true
	}
	var out []string
	for _, line := range before {
		if slices.ContainsFunc(after, func(now string) bool { return now == line || gainsFields(line, now) }) {
			continue
		}
		var became []string
		for _, now := range after {
			if !known[now] && subject(name, now) == subject(name, line) {
				became = append(became, printed(now))
			}
		}
		if len(became) == 0 {
			out = append(out, "removed: "+printed(line))
			continue
		}
		out = append(out, "changed: "+printed(line)+" => "+strings.Join(became, " | "))
	}
	return out
}

// printed is a listing line as a message shows it, its columns one space apart.
func printed(line string) string {
	return strings.TrimRight(strings.ReplaceAll(line, "\t", " "), " ")
}

// subject is the part of a listing line that says what the line describes: the
// verb and flag, the error of an exit status, the API identifier.
func subject(name, line string) string {
	cols := strings.Split(line, "\t")
	if name == cliListing {
		switch {
		case cols[0] == "flag" && len(cols) > 3:
			cols = cols[:3]
		case cols[0] == "exit" && len(cols) > 2:
			cols = []string{cols[0], cols[2]}
		case cols[0] == "global" && len(cols) > 2:
			cols = cols[:2]
		}
		return strings.Join(cols, "\t")
	}
	ident := cols[1]
	// A pointer receiver, "(*T[K]).Method", holds the delimiters itself.
	start := 0
	if strings.HasPrefix(ident, "(") {
		start = strings.Index(ident, ")") + 1
	}
	if i := strings.IndexAny(ident[start:], " [{"); i >= 0 {
		ident = ident[:start+i]
	}
	return cols[0] + "\t" + ident
}

// gainsFields reports whether after is the fields line before with names added
// and the names it had still there in the same order.
func gainsFields(before, after string) bool {
	owner, was, ok := fieldNames(before)
	nowOwner, now, nowOK := fieldNames(after)
	if !ok || !nowOK || owner != nowOwner {
		return false
	}
	for _, n := range now {
		if len(was) > 0 && was[0] == n {
			was = was[1:]
		}
	}
	return len(was) == 0
}

// fieldNames splits an API line of kind fields, "fields\tT{A,B}".
func fieldNames(line string) (owner string, names []string, ok bool) {
	rest, isFields := strings.CutPrefix(line, "fields\t")
	owner, body, hasBody := strings.Cut(rest, "{")
	body, closed := strings.CutSuffix(body, "}")
	if !isFields || !hasBody || !closed {
		return "", nil, false
	}
	if body == "" {
		return owner, nil, true
	}
	return owner, strings.Split(body, ","), true
}
