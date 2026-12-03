package workflows

import (
	"strings"
	"testing"
)

// preflightIf is the preflight job's condition: none (ci-template v1.67). A
// draft's run reaches preflight's hold step, which holds it (verdict `held`),
// so every other job skips and CI Gate reports it held (v1.70: passing only
// under the merge queue); v1.26-v1.66 skipped
// preflight itself on a draft.
const preflightIf = ""

// guardRun is the schedule guard's `run` verdict (ci-template v1.29.3,
// v1.30): every job but preflight and CI Gate runs only on it, so a refused
// run (a workflow_dispatch off main, a PR from a checkpoint branch) starts
// nothing.
const guardRun = "needs.preflight.outputs.verdict == 'run'"

// The `if:` conditions each tier's jobs carry: PR tier, image, lint-gates, full tier and nightly.
// ci-template v1.67 (the Tenant Agent's order 2026-12-01 18:17Z, replacing
// ruling 742 (2)): a pull_request run is the fast tier unless it carries
// ci:full, so integration and FIPS, which carry CI_FULL_TIER's expression, are
// the full tier (`full` in CI Gate) and run in the merge queue.
const (
	prJobIf = "${{ !github.event.pull_request.draft && " + guardRun + " }}"
	// pullJobIf is a pull-request-only job's (go-luks2 CI speed: Merged
	// Tree): prJobIf on a pull_request event, skipped on push, merge_group,
	// schedule and workflow_dispatch; CI Gate reads it `pull`.
	pullJobIf   = "${{ github.event_name == 'pull_request' && !github.event.pull_request.draft && " + guardRun + " }}"
	codeJobIf   = "${{ " + guardRun + " && needs.preflight.outputs.docs_only != 'true' }}"
	scopedJobIf = "${{ !github.event.pull_request.draft && " + guardRun + " && needs.preflight.outputs.lint_gates != 'false' }}"
	fullJobIf   = "${{ " + fullJobCond + " }}"
	fullJobCond = fullTierCond + " && !github.event.pull_request.draft && " + guardRun + " && needs.preflight.outputs.docs_only != 'true'"
	// integrationJobIf is the integration job's (ci-template v1.76 (a)):
	// fullJobIf, and a ci:full pull request whose changed files match no
	// INTEGRATION_PATTERN skips it (preflight's integration_paths).
	integrationJobIf = "${{ " + fullJobCond + " && needs.preflight.outputs.integration_paths != 'false' }}"
	nightlyJobIf     = "${{ (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') && " + guardRun + " }}"
	// fullTierCond is CI_FULL_TIER's condition (v1.67: a pull_request only
	// when it carries ci:full); fullJobIf adds no draft, the guard and no
	// docs-only PR.
	fullTierCond = "(github.event_name != 'workflow_dispatch' || github.ref == 'refs/heads/main' || github.ref == 'refs/heads/ci/deps-bump') && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'ci:full'))"
	// gateIf is CI Gate's (ci-template v1.67): always() on a merge_group run
	// and on a pull request unless CI_MERGE_QUEUE is `true`, the
	// negated cancel check otherwise; a schedule run whose guard reads main as busy skips it (no
	// workflow here is scheduled); v1.73: under the merge queue a draft pull
	// request that preflight held skips it.
	gateIf = "${{ ((github.event_name == 'merge_group' || (startsWith(github.event_name, 'pull_request') && vars.CI_MERGE_QUEUE != 'true')) && always() || !cancelled()) && (github.event_name != 'schedule' || needs.preflight.outputs.verdict != 'busy') && !(github.event_name == 'pull_request' && vars.CI_MERGE_QUEUE == 'true' && needs.preflight.result == 'success' && needs.preflight.outputs.verdict == 'held' && startsWith(needs.preflight.outputs.hold, 'draft')) }}" //nolint:misspell // the expression function's spelling, not prose
)

// TestDraftPullRequestSkipsEveryJobButTheGate: every job but preflight and
// CI Gate skips on a draft, so a draft head posts no green status of its own.
// Preflight has no job-level `if:` (v1.67): its hold step holds a draft, and
// every other job needs preflight and runs only on its guard's `run`; the
// image job carries no draft rule of its own and skips on `held`.
func TestDraftPullRequestSkipsEveryJobButTheGate(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	for _, id := range jobIDs(t, ci) {
		if id == "ci-gate" {
			continue
		}
		text := job(t, ci, id)
		cond := jobIfOf(t, text)
		want := prJobIf
		switch {
		case id == "preflight":
			want = preflightIf
		case contains(nightlyTier, id):
			// Soak runs on dispatch only: no pull request, so no draft.
			want = nightlyJobIf
		case id == "integration":
			want = integrationJobIf
		case contains(fullTier, id):
			want = fullJobIf
		case contains(codeTier, id):
			want = codeJobIf
		case contains(scopedTier, id):
			want = scopedJobIf
		case contains(pullTier, id):
			want = pullJobIf
		}
		if cond != want {
			t.Errorf("job %s has if %q, want %q: a draft PR runs no CI, and nothing runs without the guard's run", id, cond, want)
		}
		if id != "preflight" && !contains(needs(t, text), "preflight") {
			t.Errorf("job %s does not need preflight, so neither a draft nor a refused run skips it", id)
		}
	}
}

// TestCIGateFailsOnADraft: a draft that preflight did not hold (v1.67 holds a
// draft first, TestCIGateReportsAHeldRun) still fails CI Gate without reading a
// single result, so no draft head carries a green or skipped gate into its
// merge.
func TestCIGateFailsOnADraft(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	gate := job(t, ci, "ci-gate")
	if got := jobIfOf(t, gate); got != gateIf {
		t.Errorf("CI Gate has if %q, want %q", got, gateIf)
	}
	if !strings.Contains(gate, "DRAFT: ${{ github.event.pull_request.draft == true }}") {
		t.Error("CI Gate's DRAFT is not ${{ github.event.pull_request.draft == true }}")
	}
	for _, results := range []string{"skipped", "success"} {
		all := map[string]string{}
		for _, j := range allJobs() {
			all[j] = results
		}
		script := gateScript(t, all)
		code, out := runGateDraft(t, script, "false", "false", "true")
		if code != 1 || !strings.Contains(out, "FAIL draft pull request") {
			t.Errorf("a draft with every job %s: exit %d, output %q; want exit 1 and the draft failure", results, code, out)
		}
		if strings.Contains(out, "CI gate passed") || strings.Contains(out, "OK ") {
			t.Errorf("a draft with every job %s read the results anyway: %q", results, out)
		}
	}
	all := map[string]string{}
	for _, j := range allJobs() {
		all[j] = "success"
	}
	if code, out := runGateDraft(t, gateScript(t, all), "true", "true", "false"); code != 0 {
		t.Errorf("a ready PR with every job green: exit %d, output %q", code, out)
	}
}

// TestLintGatesJob (ci-template v1.27): a repository's `make lint-gates`
// runs in its own job in parallel with the lint job, and only when the
// Makefile or a tracked *.mk defines the target. v1.29.1 drops -k, so the
// first failing gate ends the step. v1.30 scopes it on a PR to the changed
// files LINT_GATES_PATTERN matches (`scoped` in CI Gate).
func TestLintGatesJob(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	lg := job(t, ci, "lint-gates")

	if !contains(scopedTier, "lint-gates") || contains(prTier, "lint-gates") || contains(fullTier, "lint-gates") || contains(nightlyTier, "lint-gates") {
		t.Error("lint-gates is not the scoped tier")
	}
	if got := jobIfOf(t, lg); got != scopedJobIf {
		t.Errorf("lint-gates has if %q, want %q", got, scopedJobIf)
	}
	if !contains(needs(t, job(t, ci, "ci-gate")), "lint-gates") {
		t.Error("CI Gate does not need lint-gates")
	}
	if !strings.Contains(ci, "check lint-gates  \"${{ needs.lint-gates.result }}\" scoped\n") {
		t.Error("CI Gate does not check lint-gates as scoped")
	}
	if contains(needs(t, lg), "image") || contains(needs(t, lg), "lint") {
		t.Error("lint-gates needs the image or lint job; it runs beside them, not after them")
	}

	steps := stepRun(t, lg)
	probe := steps["Does the Makefile define lint-gates?"]
	if probe == "" || strings.Contains(probe, "make ") {
		t.Errorf("the probe step is missing or runs a recipe: %q", probe)
	}
	if !strings.Contains(probe, "git ls-files -- Makefile '*.mk'") || !strings.Contains(probe, "has_target=") {
		t.Errorf("the probe does not look for the target in the Makefile and tracked *.mk: %q", probe)
	}
	run := steps["make lint-gates"]
	// No -k: the first failing gate ends the step.
	if !strings.Contains(run, `make ci-toolchain-run CMD="make lint-gates `) {
		t.Errorf("lint-gates does not run make lint-gates, without -k, in the toolchain image: %q", run)
	}
	const defined = "steps.probe.outputs.has_target == 'true'"
	for _, block := range strings.Split(lg, "\n      - ")[1:] {
		name, _, _ := strings.Cut(strings.TrimPrefix(block, "name: "), "\n")
		switch {
		case strings.HasPrefix(block, "uses: "), name == "Mask the forge credentials", name == "Mask the LAN addresses",
			name == "Does the Makefile define lint-gates?", name == "Tear down":
		case !strings.Contains(block, defined):
			t.Errorf("lint-gates step %q runs whether or not the Makefile defines the target", name)
		}
	}
}

// TestCIHeaderNamesTheTemplateVersion: line 1 names the template revision the
// workflow is an instance of.
func TestCIHeaderNamesTheTemplateVersion(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	if first, _, _ := strings.Cut(ci, "\n"); first != "# ci-template: v1.78 (customized)" {
		t.Errorf("ci.yml's first line is %q, want the v1.78 header", first)
	}
}
