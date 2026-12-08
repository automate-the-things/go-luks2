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
