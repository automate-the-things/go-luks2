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
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// changelogFile is the changelog, relative to the module root.
const changelogFile = "CHANGELOG.md"

var (
	// versionForm is a version the release targets cut, without its "v".
	versionForm = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-alpha|-rc\.[1-9][0-9]*)?$`)

	// sectionHeading is the heading of a changelog section.
	sectionHeading = regexp.MustCompile(`(?m)^## \[([^\]\n]+)\]`)
)

// CheckTree is CheckApproved for a tree with a changelog: once the surfaces are
// frozen, a release record that is not of the newest section of the changelog
// is an error that wraps ErrOtherRecord. A record written between releases,
// which would accept every break made since the last one, is seen that way.
func CheckTree(root fs.FS) (string, []Approved, error) {
	release, approved, err := CheckApproved(root)
	if err != nil || release == "" {
		return release, approved, err
	}
	data, err := fs.ReadFile(root, changelogFile)
	if errors.Is(err, fs.ErrNotExist) {
		return release, approved, nil
	}
	if err != nil {
		return "", nil, err
	}
	if newest := newestSection(string(data)); newest != release {
		return "", nil, fmt.Errorf("%w: %s records %q, the newest section is %q", ErrOtherRecord, releasedFile, release, newest)
	}
	return release, approved, nil
}

// newestSection returns the version of the first section of a changelog that
// names one, "" when none does.
func newestSection(changelog string) string {
	for _, heading := range sectionHeading.FindAllStringSubmatch(changelog, -1) {
		if heading[1] != "Unreleased" {
			return heading[1]
		}
	}
	return ""
}

// Release writes the state of the public surfaces for the release of version
// in the module at dir, and returns its release notes: one line per approved
// break, "" when there is none. It records the surfaces of the tree as that
// release and moves the entries of the list from "breaks" to "released".
//
// It writes nothing when the tree does not pass CheckTree, or when an entry
// names another release than version.
func Release(dir, version string) (string, error) {
	version = strings.TrimPrefix(version, "v")
	if !versionForm.MatchString(version) {
		return "", fmt.Errorf("%w: %q is not X.Y.Z, X.Y.Z-alpha or X.Y.Z-rc.N", ErrUsage, version)
	}
	root := os.DirFS(dir)
	_, entries, err := CheckTree(root)
	if err != nil {
		return "", err
	}
	var other []string
	for _, e := range entries {
		if strings.TrimPrefix(e.Release, "v") != version {
			other = append(other, e.Release+": "+e.change().String())
		}
	}
	if err := withLines(fmt.Errorf("%w than %s", ErrOtherRelease, version), other); err != nil {
		return "", err
	}

	record, err := Collect(root)
	if err != nil {
		return "", err
	}
	record.Release = version
	var list approvals
	if err := readJSON(root, breaksFile, &list); err != nil {
		return "", err
	}
	// Not nil, so an empty list is written as one.
	list.Released = append(append([]json.RawMessage{}, list.Released...), list.Breaks...)
	list.Breaks = []json.RawMessage{}

	recordData, err := encode(record)
	if err != nil {
		return "", err
	}
	listData, err := encode(list)
	if err != nil {
		return "", err
	}
	// The record first: if only it is written, the entries match no break and
	// the check fails.
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(releasedFile)), recordData, 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(breaksFile)), listData, 0o600); err != nil {
		return "", err
	}
	return notes(entries), nil
}

// encode returns v as the JSON files of this command are written.
func encode(v any) ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// notes returns the part of a changelog section that names entries, in the
// form changelog.d/README.md gives.
func notes(entries []Approved) string {
	if len(entries) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString("### Changed — BREAKING: approved breaks of the public surfaces\n\n")
	for _, e := range entries {
		fmt.Fprintf(&out, "- **public-surface-stability**: %s: %s. Reason: %s. Use instead: %s. Approval: %s.\n",
			codeSpan(e.Surface), codeSpan(e.Change), phrase(e.Reason), phrase(e.Replacement), phrase(e.Approval))
	}
	return out.String()
}

// phrase is text on one line without its full stop, so that no field of an
// entry starts a heading or a list of its own.
func phrase(text string) string {
	return strings.TrimSuffix(strings.Join(strings.Fields(text), " "), ".")
}

// codeSpan is text as a Markdown code span. A quoted struct tag can hold
// backticks, so the delimiter is longer than any run of them in text.
func codeSpan(text string) string {
	fence := "`"
	for strings.Contains(text, fence) {
		fence += "`"
	}
	if strings.HasPrefix(text, "`") || strings.HasSuffix(text, "`") {
		text = " " + text + " "
	}
	return fence + text + fence
}
