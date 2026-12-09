package workflows

import (
	"regexp"
	"strings"
	"testing"
)

// runShell drops the shell and YAML comments from a step's run value: a
// line that starts with `#`, and the rest of a line after a `#` that follows
// a blank. What is left is what the runner executes.
func runShell(run string) string {
	var out []string
	for _, line := range strings.Split(run, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		if i := strings.Index(line, "\t#"); i >= 0 {
			line = line[:i]
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// topScripts matches a path under the repository's top-level scripts/ (as
// `scripts/x` or `./scripts/x`), not .github/scripts/, which ships with the
// workflows.
var topScripts = regexp.MustCompile(`(?:^|[\s"'=(;&|])(?:\./)?scripts/`)

// TestCIRunsNoScriptsDirectory pins that no run line of ci.yml calls a
// script under scripts/: the public release ships no shell scripts, so such a
// step fails with exit 127. Comments may still name the template scripts.
func TestCIRunsNoScriptsDirectory(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	_, jobsText, ok := strings.Cut(ci, "\njobs:\n")
	if !ok {
		t.Fatal("ci.yml has no jobs: key")
	}
	names := regexp.MustCompile(`(?m)^  ([A-Za-z0-9_-]+):$`).FindAllStringSubmatch(jobsText, -1)
	if len(names) == 0 {
		t.Fatal("ci.yml lists no jobs")
	}
	for _, m := range names {
		for step, run := range stepRun(t, job(t, ci, m[1])) {
			if topScripts.MatchString(runShell(run)) {
				t.Errorf("job %s, step %q runs a script under scripts/, which this repository does not ship; use the Makefile recipe (make ci-toolchain-run)", m[1], step)
			}
		}
	}
}

// TestGovulncheckRunsThroughToolchainRun pins the govulncheck step of the
// lint job to `make ci-toolchain-run`, with the network for the
// vulnerability database and the build tags as a comma list.
func TestGovulncheckRunsThroughToolchainRun(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	lint := job(t, ci, "lint")
	const name = "govulncheck (go.mod or go.sum changed, v1.81)"
	block := stepBlock(t, lint, name)
	if !strings.Contains(block, "IN_IMAGE_NETWORK: bridge") {
		t.Errorf("step %q lost IN_IMAGE_NETWORK: bridge", name)
	}
	run := runShell(stepRun(t, lint)[name])
	if !strings.Contains(run, `make ci-toolchain-run CMD="govulncheck -tags '$tags' ./..."`) {
		t.Errorf("step %q does not run govulncheck through make ci-toolchain-run:\n%s", name, run)
	}
	if !strings.Contains(run, `tags=$(printf '%s' "$GO_BUILD_TAGS" | tr -s ' ' ',')`) {
		t.Errorf("step %q lost the comma tag list", name)
	}
}
