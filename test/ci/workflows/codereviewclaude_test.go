package workflows

import (
	"strings"
	"testing"
)

// claudeReviewHeader is the first-line marker of the code-review-claude
// template release this repository has adopted.
const claudeReviewHeader = "# code-review-claude-template: v1.3.2"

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

// TestCodeReviewClaudeGrantsNoPermission pins how the adopted template grants
// no GITHUB_TOKEN permission: template v1.1.2 writes it in block form,
// `permissions:` with `contents: none` alone, which grants nothing (GitHub
// sets every unlisted scope to none) and stays inside the runner-label
// check's YAML subset, which refuses a flow mapping such as `{}`.
func TestCodeReviewClaudeGrantsNoPermission(t *testing.T) {
	src, present := readUnlessStripped(t, ".github/workflows/code-review-claude.yml")
	if !present {
		return
	}
	// Template v1.1.2 grants no permission as `permissions:` with
	// `contents: none` alone, at the top level and on the review-claude-post
	// job. Template code changes come from the template, so the workflow
	// carries that form byte for byte.
	lines := strings.Split(src, "\n")
	post := -1
	for i, l := range lines {
		if l == "  review-claude-post:" {
			post = i
			break
		}
	}
	// Template v1.3.0 removed the review-claude-post job (the host executor
	// files the verdict, no reviewer token in a job); the job-level check
	// below applies while such a job exists.
	indent := func(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }
	// grantsNone reports whether a `permissions:` key at indent ind appears
	// at or after from, before the next line at indent stop or less (stop < 0:
	// no limit), and maps `contents: none` alone.
	grantsNone := func(from, ind, stop int) bool {
		pad := strings.Repeat(" ", ind)
		for i := from; i < len(lines); i++ {
			l := lines[i]
			if l == pad+"permissions:" {
				var body []string
				for _, b := range lines[i+1:] {
					if strings.TrimSpace(b) == "" {
						continue
					}
					if indent(b) <= ind {
						break
					}
					body = append(body, b)
				}
				return len(body) == 1 && body[0] == pad+"  contents: none"
			}
			if stop >= 0 && strings.TrimSpace(l) != "" && indent(l) <= stop {
				return false
			}
		}
		return false
	}
	if !grantsNone(0, 0, -1) {
		t.Error("code-review-claude.yml: top level does not grant `permissions:` `contents: none` alone")
	}
	if post >= 0 && !grantsNone(post+1, 4, 2) {
		t.Error("code-review-claude.yml: job review-claude-post does not grant `permissions:` `contents: none` alone")
	}
	for i, l := range lines {
		if strings.TrimSpace(l) == "permissions: {}" {
			t.Errorf("code-review-claude.yml:%d: `permissions: {}` is a flow mapping; template v1.1.2 writes block form", i+1)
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
