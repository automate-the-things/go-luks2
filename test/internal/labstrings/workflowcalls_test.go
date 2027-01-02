// Copyright (c) 2026 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package labstrings

import (
	"strings"
	"testing"
)

// callStrip strips one workflow and one action, whatever the repository's own
// list says.
var callStrip = []Unpublishable{
	{Path: workflowDir + "internal.yml", Reason: "internal"},
	{Path: ".github/actions/internal/**", Reason: "internal"},
}

// TestMissingWorkflowCalls_ReportsAStrippedOrAbsentCall: a published workflow's
// local call is a finding, naming the line and the target, unless the export
// carries the target.
func TestMissingWorkflowCalls_ReportsAStrippedOrAbsentCall(t *testing.T) {
	const stripped, absent = "stripped at publish", "the index does not have"
	tree := map[string]string{
		workflowDir + "internal.yml":            "on: workflow_call\n",
		workflowDir + "nightly.yml":             "on: schedule\n",
		".github/actions/internal/action.yml":   "name: internal\n",
		".github/actions/setup/action.yml":      "name: setup\n",
		".github/actions/image/Dockerfile":      "FROM scratch\n",
		".github/actions/undefined/README.md":   "no action here\n",
		".github/actions/ignored/action.yaml":   "name: ignored\n",
		".github/actions/alternate/action.yaml": "name: alternate\n",
	}
	for _, tc := range []struct {
		name, line string
		target     string // the target a finding names
		want       string // what it says of it; empty for no finding
	}{
		{"bare stripped workflow", "    uses: ./.github/workflows/internal.yml", ".github/workflows/internal.yml", stripped},
		{"double-quoted stripped workflow", `    uses: "./.github/workflows/internal.yml"`, ".github/workflows/internal.yml", stripped},
		{"single-quoted stripped workflow", "    uses: './.github/workflows/internal.yml'", ".github/workflows/internal.yml", stripped},
		{"trailing comment", "    uses: ./.github/workflows/internal.yml # why", ".github/workflows/internal.yml", stripped},
		{"CRLF line", "    uses: ./.github/workflows/internal.yml\r", ".github/workflows/internal.yml", stripped},
		{"quoted key", `    "uses": ./.github/workflows/internal.yml`, ".github/workflows/internal.yml", stripped},
		{"absent workflow", "    uses: ./.github/workflows/gone.yml", ".github/workflows/gone.yml", absent},
		{"stripped action", "      - uses: ./.github/actions/internal", ".github/actions/internal", stripped},
		{"stripped action, trailing slash", "      - uses: ./.github/actions/internal/", ".github/actions/internal", stripped},
		{"export-ignored action", "      - uses: ./.github/actions/ignored", ".github/actions/ignored", stripped},
		{"absent action", "        uses: ./.github/actions/gone", ".github/actions/gone", absent},
		{"directory that defines no action", "      - uses: ./.github/actions/undefined", ".github/actions/undefined", absent},

		{"exported workflow", "    uses: ./.github/workflows/nightly.yml", "", ""},
		{"exported action", "      - uses: ./.github/actions/setup", "", ""},
		{"exported action, .yaml", "      - uses: './.github/actions/alternate'", "", ""},
		{"exported Dockerfile action", "      - uses: ./.github/actions/image", "", ""},
		{"remote action", "      - uses: owner/repo@0123456789abcdef0123456789abcdef01234567 # v1", "", ""},
		{"remote workflow", "    uses: owner/repo/.github/workflows/internal.yml@0123456789abcdef0123456789abcdef01234567", "", ""},
		{"comment", "    # uses: ./.github/workflows/internal.yml", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{workflowDir + "ci.yml": "jobs:\n  call:\n" + tc.line + "\n"}
			for name, content := range tree {
				files[name] = content
			}
			entries := entriesOf(files)
			for i := range entries {
				entries[i].ExportIgnored = strings.HasPrefix(entries[i].Path, ".github/actions/ignored/")
			}
			findings := MissingWorkflowCalls(entries, callStrip)
			if tc.want == "" {
				if len(findings) != 0 {
					t.Errorf("findings = %v, want none", findings)
				}
				return
			}
			if len(findings) != 1 {
				t.Fatalf("findings = %v, want exactly one", findings)
			}
			if findings[0].Path != workflowDir+"ci.yml" {
				t.Errorf("Path = %q, want the caller", findings[0].Path)
			}
			for _, want := range []string{"line 3 calls ./" + tc.target + ",", tc.want} {
				if !strings.Contains(findings[0].Reason, want) {
					t.Errorf("Reason = %q, want it to contain %q", findings[0].Reason, want)
				}
			}
		})
	}
}

// TestMissingWorkflowCalls_IgnoresCallsOfStrippedWorkflows: a workflow that is
// not in the export may call one that is not either, and so may a file that is
// no workflow.
func TestMissingWorkflowCalls_IgnoresCallsOfStrippedWorkflows(t *testing.T) {
	const calls = "jobs:\n  call:\n    uses: ./.github/workflows/gone.yml\n"
	entries := entriesOf(map[string]string{
		workflowDir + "internal.yml": calls,
		"docs/workflows.md":          calls,
		workflowDir + "release.yml":  calls,
	})
	for i := range entries {
		entries[i].ExportIgnored = entries[i].Path == workflowDir+"release.yml"
	}
	if findings := MissingWorkflowCalls(entries, callStrip); len(findings) != 0 {
		t.Errorf("findings = %v, want none", findings)
	}
}
