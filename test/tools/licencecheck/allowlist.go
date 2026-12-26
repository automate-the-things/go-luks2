// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"regexp"
	"strings"
)

// exceptionFields is the number of fields of an exception line:
// module | SPDX id | where linked | reason | approval.
const exceptionFields = 5

// spdxID matches one SPDX license identifier.
var spdxID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]*$`)

// exception admits one license for one module, at any version.
type exception struct {
	module string
	id     string
	line   int
	text   string
	// matched is set when a checked module carries the license.
	matched bool
}

// allowlist is the parsed license allowlist.
type allowlist struct {
	path       string
	ids        map[string]bool
	exceptions []*exception
}

// parseAllowlist reads the allowlist: one SPDX id a line, exceptions as
// `|`-separated lines, `#` starting a comment line or a comment after an id.
// An exception line is taken whole, because its approval may be written `#N`.
func parseAllowlist(path string, data []byte) (*allowlist, error) {
	list := &allowlist{path: path, ids: map[string]bool{}}
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		malformed := &AllowlistError{Path: path, Line: i + 1, Text: line, Err: ErrAllowlistSyntax}
		if !strings.Contains(line, "|") {
			id, _, _ := strings.Cut(line, "#")
			id = strings.TrimSpace(id)
			if !spdxID.MatchString(id) {
				return nil, malformed
			}
			list.ids[id] = true
			continue
		}
		fields := strings.Split(line, "|")
		if len(fields) != exceptionFields {
			return nil, malformed
		}
		for j, f := range fields {
			fields[j] = strings.TrimSpace(f)
			if fields[j] == "" {
				return nil, malformed
			}
		}
		if !spdxID.MatchString(fields[1]) {
			return nil, malformed
		}
		list.exceptions = append(list.exceptions, &exception{module: fields[0], id: fields[1], line: i + 1, text: line})
	}
	return list, nil
}

// allows reports whether module may carry the license id, and marks every
// exception that names the pair as matched.
func (l *allowlist) allows(module, id string) bool {
	ok := l.ids[id]
	for _, e := range l.exceptions {
		if e.module == module && e.id == id {
			e.matched = true
			ok = true
		}
	}
	return ok
}

// stale returns one error for each exception nothing matched.
func (l *allowlist) stale() []error {
	var errs []error
	for _, e := range l.exceptions {
		if !e.matched {
			errs = append(errs, &AllowlistError{Path: l.path, Line: e.line, Text: e.text, Err: ErrStaleException})
		}
	}
	return errs
}
