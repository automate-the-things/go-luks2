// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"regexp"
	"strings"
	"testing"
)

// TestLintGatesRunOnEveryPullRequest: the license check is a gate of
// `make lint-gates`, which the Lint job runs when a changed file matches
// LINT_GATES_PATTERN. While the check is there, the pattern must match every
// file: a narrower one lets a pull request skip the check. TestLintGatesJob
// covers the step itself.
func TestLintGatesRunOnEveryPullRequest(t *testing.T) {
	target := regexp.MustCompile(`(?m)^lint-gates:([^=#\n]*)`).FindStringSubmatch(readFile(t, "Makefile"))
	if target == nil {
		t.Fatal("the Makefile defines no lint-gates target")
	}
	if !regexp.MustCompile(`(^|\s)licen[c]e-check(\s|$)`).MatchString(target[1]) {
		t.Errorf("lint-gates needs %q, not the license check", strings.TrimSpace(target[1]))
	}
	patterns := regexp.MustCompile(`(?m)^ *LINT_GATES_PATTERN:.*$`).FindAllString(readFile(t, ".github/workflows/ci.yml"), -1)
	if len(patterns) != 1 || strings.TrimSpace(patterns[0]) != "LINT_GATES_PATTERN: '.'" {
		t.Errorf("ci.yml sets %q, want LINT_GATES_PATTERN: '.' once", patterns)
	}
}
