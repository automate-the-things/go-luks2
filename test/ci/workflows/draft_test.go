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
	pullJobIf = "${{ github.event_name == 'pull_request' && !github.event.pull_request.draft && " + guardRun + " }}"
	// diffJobIf is a diff job's (ci-template v1.80 gitleaks): pull_request
	// and merge_group only, never on a draft.
	diffJobIf = "${{ (github.event_name == 'pull_request' || github.event_name == 'merge_group') && !github.event.pull_request.draft && " + guardRun + " }}"
	codeJobIf = "${{ " + guardRun + " && needs.preflight.outputs.docs_only != 'true' && needs.preflight.outputs.code_paths != 'false' }}"
	// goCodeJobIf is the image job's (ci-template v1.86.0): codeJobIf, and a
	// pull request under the merge queue whose files are all docs or
	// CI_COMPONENTS files skips it (preflight's go_paths).
	goCodeJobIf = "${{ " + guardRun + " && needs.preflight.outputs.docs_only != 'true' && needs.preflight.outputs.code_paths != 'false' && " + goPathsTerm + " }}"
	goPathsTerm = "needs.preflight.outputs.go_paths != 'false'"
	scopedJobIf = "${{ !github.event.pull_request.draft && " + guardRun + " && needs.preflight.outputs.lint_gates != 'false' }}"
	fullJobIf   = "${{ " + fullJobCond + " }}"
	fullJobCond = fullTierCond + " && !github.event.pull_request.draft && " + guardRun + " && needs.preflight.outputs.docs_only != 'true'"
	// integrationJobIf is the integration job's (ci-template v1.76 (a)):
	// fullJobIf, and a ci:full pull request whose changed files match no
	// INTEGRATION_PATTERN skips it (preflight's integration_paths); v1.84.0:
	// so does a pull request under the merge queue that misses CODE_PATTERN
	// (preflight's code_paths).
	// v1.86.0: and integration-image selected at least one shard
	// (it_shards, `[]` only when a scoped pull request selected none).
	integrationJobIf = "${{ " + fullJobCond + " && needs.preflight.outputs.code_paths != 'false' && needs.preflight.outputs.integration_paths != 'false' && needs.integration-image.outputs.it_shards != '[]' }}"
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

// cancelFunc is GitHub Actions' status function that is true once a run is
// canceled, spelled as Actions spells it (with two l's). The literal is
// joined from two parts: the US-locale spell check reads the whole word as
// prose, and no lint directive is added for it.
const cancelFunc = "cancel" + "led()"

// ci-template v1.85.0: the toolchain image is built at most once per run.
const (
	// handoverTerms are the three terms every job that needs the toolchain
	// job carries after its tier's terms (v1.85.1 adoption note (b)): without
	// them Actions skips the job whenever toolchain skips on a registry hit.
	handoverTerms = "!" + cancelFunc + " && needs.preflight.result == 'success' && contains(fromJSON('[\"success\",\"skipped\"]'), needs.toolchain.result)"
	// toolchainJobIf is the toolchain job's: github.com, the guard's run, a
	// registry miss and hosted image jobs. go-luks2 has no merge queue skip
	// term: Race, FIPS and Merged Tree, which take the image too, are never
	// skipped by a merge queue proof. CI Gate reads it `once`.
	toolchainJobIf = "${{ github.server_url == 'https://github.com' && " + guardRun + " && needs.preflight.outputs.toolchain_hit == 'false' && needs.preflight.outputs.docs_push != 'true' && !contains(needs.preflight.outputs.runner_docker, 'self-hosted') }}"
	// integrationImageJobIf is the integration-image job's, its handover and
	// merge queue terms removed: wherever the image job runs, and never on a
	// draft. CI Gate reads it `code`.
	integrationImageJobIf = "${{ !github.event.pull_request.draft && " + guardRun + " && needs.preflight.outputs.docs_only != 'true' && needs.preflight.outputs.code_paths != 'false' && " + goPathsTerm + " }}"
	// integrationImageMQSkip skips integration-image on a merge_group run
	// only when a pull_request run proved both it and integration.
	integrationImageMQSkip = " && !(contains(needs.preflight.outputs.mq_skip, ',integration-image,') && contains(needs.preflight.outputs.mq_skip, ',integration,'))"
	// takesIntegrationImage are integration's and soak's terms (ci-template
	// v1.85.0, from the go-enclave canary): integration-image ran past a
	// skipped toolchain job, so they name its success with a status function.
	takesIntegrationImage = " && !" + cancelFunc + " && needs.preflight.result == 'success' && needs.integration-image.result == 'success'"
	// coverageNeedsTerms are integration-coverage's own: it merges Race's
	// and the shards' profiles, so it runs only on both successes.
	coverageNeedsTerms = " && needs.test-race.result == 'success' && needs.integration.result == 'success'"
	// publishIntegrationImageIf is the integration image's one writer's: a
	// push or dispatch on main whose integration-image job built the image.
	publishIntegrationImageIf = "${{ !" + cancelFunc + " && github.server_url == 'https://github.com' && github.ref == 'refs/heads/main' && (github.event_name == 'push' || github.event_name == 'workflow_dispatch') && needs.preflight.result == 'success' && contains(fromJSON('[\"success\",\"skipped\"]'), needs.toolchain.result) && needs.integration-image.result == 'success' && needs.integration-image.outputs.artifact != '' }}"
)

// tierCondOf returns a ci.yml job's `if:` with the terms its tier does not
// decide removed: its merge queue proof term and, for a job that needs the
// toolchain job, the handover terms, which such a job must carry exactly once
// and no other job may carry.
func tierCondOf(t *testing.T, id, text string) string {
	t.Helper()
	cond := jobIfOf(t, text)
	if id == "integration-image" {
		if strings.Count(cond, integrationImageMQSkip) != 1 {
			t.Errorf("job %s lacks its merge queue term %q", id, integrationImageMQSkip)
		}
		cond = strings.Replace(cond, integrationImageMQSkip, "", 1)
	} else if contains(mqProofJobs, id) {
		cond = strings.Replace(cond, mqSkipTerm(id), "", 1)
	}
	if id == "integration" || id == "soak" {
		// They take the integration image, which ran past a skipped
		// toolchain job; without a status function Actions skips them.
		if strings.Count(cond, takesIntegrationImage) != 1 {
			t.Errorf("job %s lacks %q", id, takesIntegrationImage)
		}
		cond = strings.Replace(cond, takesIntegrationImage, "", 1)
	}
	if id == "integration-coverage" {
		// The handover terms' status function would run it after a skipped
		// or failed Race or Integration, so it names both successes.
		if strings.Count(cond, coverageNeedsTerms) != 1 {
			t.Errorf("job %s lacks %q", id, coverageNeedsTerms)
		}
		cond = strings.Replace(cond, coverageNeedsTerms, "", 1)
	}
	takes := contains(needs(t, text), "toolchain")
	switch n := strings.Count(cond, handoverTerms); {
	case takes && n != 1:
		t.Errorf("job %s needs toolchain and carries the handover terms %d times, want 1: %q", id, n, cond)
	case !takes && n != 0:
		t.Errorf("job %s carries the handover terms without needing toolchain: %q", id, cond)
	}
	cond = strings.Replace(cond, " && "+handoverTerms, "", 1)
	return strings.Replace(cond, handoverTerms+" && ", "", 1)
}

// TestDraftPullRequestSkipsEveryJobButTheGate: every job but preflight and
// CI Gate skips on a draft, so a draft head posts no green status of its own.
// Preflight has no job-level `if:` (v1.67): its hold step holds a draft, and
// every other job needs preflight and runs only on its guard's `run`; the
// image job carries no draft rule of its own and skips on `held`.
func TestDraftPullRequestSkipsEveryJobButTheGate(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	for _, id := range jobIDs(t, ci) {
		if id == "ci-gate" || outsideGate[id] {
			continue // failure-issue runs on schedule only: TestCIFailureIssueCallerShape
		}
		if mainOnly[id] {
			continue // a push or dispatch on main only: TestCIGateTiersMatchTheJobs
		}
		text := job(t, ci, id)
		// v1.80: the merge queue proof term, and v1.85.0's handover terms; TestCIGateTiersMatchTheJobs pins both.
		cond := tierCondOf(t, id, text)
		want := prJobIf
		switch {
		case id == "preflight":
			want = preflightIf
		case id == "toolchain":
			want = toolchainJobIf
		case id == "integration-image":
			want = integrationImageJobIf
		case id == "image":
			want = goCodeJobIf // v1.86.0: preflight's go_paths
		case contains(diffTier, id):
			want = diffJobIf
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

	// v1.78 (pilot): no lint-gates job, no need of it and no CI Gate check
	// of it; Lint Gates are steps of the lint job, whose result CI Gate keeps.
	if strings.Contains(ci, "\n  lint-gates:\n") {
		t.Error("ci.yml still has a lint-gates job (v1.78 pilot: steps of lint)")
	}
	for _, id := range jobIDs(t, ci) {
		if contains(needs(t, job(t, ci, id)), "lint-gates") {
			t.Errorf("job %s needs lint-gates, which is no job", id)
		}
	}
	if strings.Contains(ci, "needs.lint-gates.") {
		t.Error("ci.yml reads needs.lint-gates, which is no job")
	}
	if contains(scopedTier, "lint-gates") || contains(prTier, "lint-gates") || contains(fullTier, "lint-gates") || contains(nightlyTier, "lint-gates") {
		t.Error("lint-gates is still in a tier list")
	}
	if !contains(needs(t, job(t, ci, "ci-gate")), "lint") {
		t.Error("CI Gate does not need lint")
	}
	if !strings.Contains(ci, "check lint        \"${{ needs.lint.result }}\" pr\n") {
		t.Error("CI Gate does not check lint")
	}

	lint := job(t, ci, "lint")
	steps := stepRun(t, lint)
	const probeName, runName = "Lint Gates - does the Makefile define lint-gates?", "Lint Gates - make lint-gates (toolchain image)"
	probe := steps[probeName]
	if probe == "" || strings.Contains(probe, "make ") {
		t.Errorf("the probe step is missing or runs a recipe: %q", probe)
	}
	if !strings.Contains(probe, "git ls-files -- Makefile '*.mk'") || !strings.Contains(probe, "has_target=") {
		t.Errorf("the probe does not look for the target in the Makefile and tracked *.mk: %q", probe)
	}
	run := steps[runName]
	// No -k: the first failing gate ends the step.
	if !strings.Contains(run, `make ci-toolchain-run CMD="make lint-gates `) {
		t.Errorf("Lint does not run make lint-gates, without -k, in the toolchain image: %q", run)
	}
	const scoped = "needs.preflight.outputs.lint_gates != 'false'"
	for _, block := range strings.Split(lint, "\n      - ")[1:] {
		name, _, _ := strings.Cut(strings.TrimPrefix(block, "name: "), "\n")
		switch name {
		case probeName:
			if !strings.Contains(block, "id: lgprobe") || !strings.Contains(block, scoped) {
				t.Errorf("the probe step has no id lgprobe or no path gate:\n%s", block)
			}
		case runName:
			for _, want := range []string{scoped, "steps.lgprobe.outputs.has_target == 'true'", "env.TOOLCHAIN_IMAGE != ''"} {
				if !strings.Contains(block, want) {
					t.Errorf("the lint-gates step is not gated on %q:\n%s", want, block)
				}
			}
		}
	}
	if p, r := strings.Index(lint, "- name: "+probeName+"\n"), strings.Index(lint, "- name: "+runName+"\n"); p < 0 || r < p {
		t.Error("the Lint Gates probe does not come before make lint-gates")
	}
}

// ciHeader is line 1 of ci.yml: ci-template v1.89.2's header, verbatim.
const ciHeader = "# ci-template: v1.89.2 — canonical CI for all first-party Go repos."

// TestCIHeaderNamesTheTemplateVersion: line 1 names the template revision the
// workflow is an instance of.
func TestCIHeaderNamesTheTemplateVersion(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	if first, _, _ := strings.Cut(ci, "\n"); first != ciHeader {
		t.Errorf("ci.yml's first line is %q, want the v1.89.2 header %q", first, ciHeader)
	}
}
