package workflows

import (
	"strings"
	"testing"
)

// claudeReviewHeader is the first-line marker of the code-review-claude
// template release this repository has adopted.
const claudeReviewHeader = "# code-review-claude-template: v1.1.1"

// TestCodeReviewClaudeTemplateAdopted pins the Claude fallback review, which
// the codex job of code-review.yml dispatches when Codex is unavailable, to
// the adopted template release.
func TestCodeReviewClaudeTemplateAdopted(t *testing.T) {
	src, present := readUnlessStripped(t, ".github/workflows/code-review-claude.yml")
	if !present {
		return
	}
	first, _, _ := strings.Cut(src, "\n")
	if !strings.HasPrefix(first, claudeReviewHeader) {
		t.Fatalf("code-review-claude.yml line 1 = %q, want prefix %q", first, claudeReviewHeader)
	}
}

// TestCodeReviewClaudeGrantsNoPermission pins the one local change to the
// adopted template: its two `permissions: {}` are written in block form,
// `contents: none` alone, which grants nothing (GitHub sets every unlisted
// scope to none) and stays inside the runner-label check's YAML subset, which
// refuses a flow mapping.
func TestCodeReviewClaudeGrantsNoPermission(t *testing.T) {
	src, present := readUnlessStripped(t, ".github/workflows/code-review-claude.yml")
	if !present {
		return
	}
	// Template v1.1.1 grants no permission as `permissions: {}`, at the top
	// level and on the review-claude-post job. Template code changes come
	// from the template, so the workflow carries that form byte for byte.
	lines := strings.Split(src, "\n")
	post := -1
	for i, l := range lines {
		if l == "  review-claude-post:" {
			post = i
			break
		}
	}
	if post < 0 {
		t.Fatal("code-review-claude.yml has no review-claude-post job")
	}
	// has reports whether want appears as a whole line at or after from,
	// before the next line at indent stop or less (stop < 0: no limit).
	has := func(from int, want string, stop int) bool {
		for _, l := range lines[from:] {
			if l == want {
				return true
			}
			if stop >= 0 && strings.TrimSpace(l) != "" && len(l)-len(strings.TrimLeft(l, " ")) <= stop {
				return false
			}
		}
		return false
	}
	if !has(0, "permissions: {}", -1) {
		t.Error("code-review-claude.yml: top level does not grant `permissions: {}`")
	}
	if !has(post+1, "    permissions: {}", 2) {
		t.Error("code-review-claude.yml: job review-claude-post does not grant `permissions: {}`")
	}
}

// TestClaudePoolRunsOnNeedsWaiver keeps the claude-pool label-list exemption
// narrow: only its two jobs, only in its file, and never without a waiver.
func TestClaudePoolRunsOnNeedsWaiver(t *testing.T) {
	waived := " " + claudePoolRunsOn + "  # self-hosted: hardware: the Claude review pool"
	cases := []struct {
		name, file, job, line string
		ok                    bool
	}{
		{"waived", "code-review-claude.yml", "review-claude", waived, true},
		{"post waived", "code-review-claude.yml", "review-claude-post", waived, true},
		{"no waiver", "code-review-claude.yml", "review-claude", " " + claudePoolRunsOn, false},
		{"other job", "code-review-claude.yml", "wait", waived, false},
		{"other file", "ci.yml", "review-claude", waived, false},
		{"credential", "code-review-claude.yml", "review-claude", " " + claudePoolRunsOn + "  # self-hosted: credential: token", false},
	}
	for _, c := range cases {
		why := runsOnViolation(c.file, c.job, c.line)
		if (why == "") != c.ok {
			t.Errorf("%s: runsOnViolation = %q, want ok=%v", c.name, why, c.ok)
		}
	}
}
