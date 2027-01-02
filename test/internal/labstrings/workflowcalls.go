// Copyright (c) 2026 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package labstrings

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// usesLine matches a line that sets `uses`, as a job's key or as a step's, and
// captures the value: double-quoted, single-quoted or bare. A comment line does
// not match. A line of a `run:` script that reads the same way does, so such a
// line can only add a finding, never hide one.
var usesLine = regexp.MustCompile(`^\s*(?:-\s+)?["']?uses["']?\s*:\s+(?:"([^"]*)"|'([^']*)'|([^\s"'#]\S*))`)

// actionFiles are the names a local action's definition can have.
var actionFiles = []string{"action.yml", "action.yaml", "Dockerfile"}

// MissingWorkflowCalls reports every `uses: ./<path>` of a published workflow
// whose target the archive export does not carry: the path is not in the
// index, or it is there and is stripped at publish. GitHub refuses to start a
// workflow that calls a reusable workflow its tree does not have, so a
// published caller needs its target published with it.
//
// A target under workflowDir is a workflow file. Any other is an action, which
// is named by its directory and is carried when the file that defines it is. A
// remote target (`owner/repo@<sha>`) is not a path of this tree. The calls of a
// workflow that does not ship are not read.
//
// Patterns are validated by ScanUnpublishable, which the gate runs first.
func MissingWorkflowCalls(entries []Entry, strip []Unpublishable) []FileFinding {
	tracked := map[string]bool{}
	exported := map[string]bool{}
	for _, e := range entries {
		if e.Kind != KindFile {
			continue
		}
		tracked[e.Path] = true
		if _, stripped := matchUnpublishable(strip, e.Path); !stripped && !e.ExportIgnored {
			exported[e.Path] = true
		}
	}
	var findings []FileFinding
	for _, e := range entries {
		if !exported[e.Path] || !strings.HasPrefix(e.Path, workflowDir) || unpublishedWorkflow(e.Path) {
			continue
		}
		for i, line := range strings.Split(string(e.Content), "\n") {
			target, ok := localCall(line)
			if !ok || anyOf(exported, callFiles(target)) {
				continue
			}
			problem := "which the index does not have: add the file, or remove the call"
			if anyOf(tracked, callFiles(target)) {
				problem = "which is stripped at publish: publish it too (PublishedWorkflows for a workflow, " +
					"and no strip rule or export-ignore entry), or remove the call"
			}
			findings = append(findings, FileFinding{
				Path:   e.Path,
				Reason: fmt.Sprintf("line %d calls ./%s, %s", i+1, target, problem),
			})
		}
	}
	return findings
}

// localCall returns the path, relative to the repository root, that a
// workflow line calls with `uses: ./<path>`.
func localCall(line string) (string, bool) {
	m := usesLine.FindStringSubmatch(line)
	if m == nil {
		return "", false
	}
	value := strings.TrimSpace(m[1] + m[2] + m[3])
	if !strings.HasPrefix(value, "./") {
		return "", false
	}
	return path.Clean(value), true
}

// callFiles returns the files one of which the tree must carry for a call of
// target to resolve.
func callFiles(target string) []string {
	if strings.HasPrefix(target, workflowDir) {
		return []string{target}
	}
	files := make([]string, 0, len(actionFiles))
	for _, name := range actionFiles {
		files = append(files, path.Join(target, name))
	}
	return files
}

// anyOf reports whether set has one of names.
func anyOf(set map[string]bool, names []string) bool {
	for _, name := range names {
		if set[name] {
			return true
		}
	}
	return false
}
