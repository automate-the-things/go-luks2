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
	lines := strings.Split(src, "\n")
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "permissions: {}") {
			t.Errorf("line %d: %q is a flow mapping; write `permissions:` with `contents: none` below it", i+1, l)
		}
	}
	// block returns the lines under the first `permissions:` at indent
	// pad found at or after line from, up to the next line at indent pad or less.
	block := func(from int, pad string) []string {
		for i := from; i < len(lines); i++ {
			if lines[i] != pad+"permissions:" {
				continue
			}
			var out []string
			for _, l := range lines[i+1:] {
				if strings.TrimSpace(l) == "" {
					continue
				}
				if !strings.HasPrefix(l, pad+" ") {
					break
				}
				out = append(out, strings.TrimSpace(l))
			}
			return out
		}
		return nil
	}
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
	for _, c := range []struct {
		name string
		got  []string
	}{
		{"top level", block(0, "")},
		{"job review-claude-post", block(post, "    ")},
	} {
		if len(c.got) != 1 || c.got[0] != "contents: none" {
			t.Errorf("%s permissions = %q, want exactly [\"contents: none\"]", c.name, c.got)
		}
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
