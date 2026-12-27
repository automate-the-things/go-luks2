// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var needsResult = regexp.MustCompile(`\$\{\{ needs\.([A-Za-z0-9_-]+)\.result \}\}`)

// gateScript returns the run script of CI Gate's `Fail closed on any
// non-success` step as written in ci.yml (ci-template v1.70: the gate's
// other step, `Report a held run (v1.70)`, is TestCIGateReportsAHeldRun's),
// with each `${{ needs.<job>.result }}` replaced by results[job]. It fails the test when
// the script is missing, names a job results lacks, leaves a job of results
// unread, or keeps any other `${{ … }}` expression: a gate the test cannot run
// in full is a gate the test cannot fail.
func gateScript(t *testing.T, results map[string]string) string {
	t.Helper()
	lines := strings.Split(stepBlock(t, job(t, readFile(t, ".github/workflows/ci.yml"), "ci-gate"), gateFailClosedStep), "\n")
	start, indent := -1, 0
	for i, l := range lines {
		if strings.TrimSpace(l) == "run: |" {
			if start >= 0 {
				t.Fatal("CI Gate's fail-closed step has more than one run block")
			}
			start, indent = i+1, len(l)-len(strings.TrimLeft(l, " "))
		}
	}
	if start < 0 {
		t.Fatal("CI Gate has no `run: |` block")
	}
	var body []string
	strip := -1
	for _, l := range lines[start:] {
		if strings.TrimSpace(l) == "" {
			body = append(body, "")
			continue
		}
		in := len(l) - len(strings.TrimLeft(l, " "))
		if in <= indent {
			break
		}
		if strip < 0 {
			strip = in
		}
		if in < strip {
			t.Fatalf("CI Gate run line %q is indented less than the first", l)
		}
		body = append(body, l[strip:])
	}
	script := strings.TrimSpace(strings.Join(body, "\n"))
	if script == "" {
		t.Fatal("CI Gate's run block is empty")
	}

	read := map[string]bool{}
	script = needsResult.ReplaceAllStringFunc(script, func(m string) string {
		id := needsResult.FindStringSubmatch(m)[1]
		v, ok := results[id]
		if !ok {
			t.Fatalf("CI Gate reads needs.%s.result, which the test has no result for", id)
		}
		read[id] = true
		return v
	})
	for id := range results {
		if !read[id] {
			t.Fatalf("CI Gate never reads needs.%s.result", id)
		}
	}
	if strings.Contains(script, "${{") {
		t.Fatalf("CI Gate's script keeps an unsubstituted expression:\n%s", script)
	}
	return script + "\n"
}

// runGateDraft is runGate with the draft flag the gate reads.
func runGateDraft(t *testing.T, script, fullTier, nightly, draft string) (int, string) {
	t.Helper()
	return runGateEnv(t, script, fullTier, nightly, draft, nil)
}

// gateEnvDefaults are the preflight values an ordinary run hands CI Gate
// (ci-template v1.29.3, v1.30): not a schedule run, the guard's `run`, no
// proof, not a docs-only PR and lint-gates selected. Since v1.70 the step
// reads no HOLD_REASON; v1.76 reads PULL (a pull_request run) and
// INTEGRATION_SEL (preflight's integration_paths), here not a pull request
// and integration selected; v1.84.0 reads CODE_SEL (preflight's code_paths),
// here selected; v1.86.0 reads GO_SEL (preflight's go_paths), here
// selected, and IT_NONE (no integration shard selected), here false.
var gateEnvDefaults = map[string]string{
	"SCHEDULE":        "false",
	"SCHEDULE_GUARD":  "run",
	"PROOF":           "",
	"DOCS_ONLY":       "false",
	"LINT_GATES_SEL":  "true",
	"PULL":            "false",
	"INTEGRATION_SEL": "true",
	"CODE_SEL":        "true",
	"GO_SEL":          "true",
	"IT_NONE":         "false",
	"DIFF_EVENT":      "true",
	"QUEUE":           "false",
	"MQ_SKIP":         "",
	"MQ_PROOF":        "",
}

// runGateEnv executes the gate script the way the runner does (bash -e with
// pipefail), with the preflight values in env over gateEnvDefaults, and
// returns its exit status and output.
func runGateEnv(t *testing.T, script, fullTier, nightly, draft string, env map[string]string) (int, string) {
	t.Helper()
	vars := []string{"FULL_TIER=" + fullTier, "NIGHTLY=" + nightly, "DRAFT=" + draft}
	for k, v := range gateEnvDefaults {
		if o, ok := env[k]; ok {
			v = o
		}
		vars = append(vars, k+"="+v)
	}
	return runStepScript(t, script, vars)
}

// runStepScript executes a step's script the way the runner does (bash -e
// with pipefail), with PATH and vars as its only environment, and returns its
// exit status and output.
func runStepScript(t *testing.T, script string, vars []string) (int, string) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash is required to run a step script: %v", err)
	}
	path := filepath.Join(t.TempDir(), "step.sh")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, "--noprofile", "--norc", "-eo", "pipefail", path) // #nosec G204 -- bash from PATH on a script this test wrote
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, vars...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, out.String()
	case errors.As(err, &exit):
		return exit.ExitCode(), out.String()
	default:
		t.Fatalf("running a step script: %v", err)
		return -1, ""
	}
}

// TestCIGateScriptDecides runs the CI Gate's script, as written, over every
// tier selection and job result. Checking that the script contains the right
// lines cannot fail when the logic around them is wrong; running it can.
func TestCIGateScriptDecides(t *testing.T) {
	type gateCase struct {
		name     string
		fullTier string
		nightly  string            // "" means false: every case but the NIGHTLY validation sets it
		results  map[string]string // overrides; every other job is success
		env      map[string]string // preflight values over gateEnvDefaults
		wantExit int
		wantLine string // "" on a pass: the script exits 0 and prints no FAIL line
	}
	var cases []gateCase
	for _, ft := range []string{"true", "false"} {
		cases = append(cases, gateCase{name: "all success/FULL_TIER=" + ft, fullTier: ft})
	}
	cases = append(cases, gateCase{name: "all success/NIGHTLY=true", fullTier: "true", nightly: "true"})
	// A docs-only PR excuses the image job's skip; integration and FIPS are the
	// full tier (v1.67), which a docs-only PR never selects (ci:full turns the
	// docs-only scope off).
	allCodeSkipped := map[string]string{}
	for _, j := range append(append(append([]string{}, fullTier...), codeTier...), nightlyTier...) {
		allCodeSkipped[j] = "skipped"
	}
	cases = append(cases,
		gateCase{name: "code tier skipped/docs-only", fullTier: "false", results: allCodeSkipped, env: map[string]string{"DOCS_ONLY": "true"}},
		gateCase{name: "code tier skipped/FULL_TIER=false", fullTier: "false", results: allCodeSkipped, wantExit: 1, wantLine: "FAIL " + codeTier[0] + " (skipped)"},
		gateCase{name: "code tier skipped/FULL_TIER=true", fullTier: "true", results: allCodeSkipped, wantExit: 1, wantLine: "FAIL " + codeTier[0] + " (skipped)"},
	)
	for _, j := range fullTier {
		cases = append(cases,
			gateCase{name: j + "=skipped/FULL_TIER=false", fullTier: "false", results: map[string]string{j: "skipped"}, wantLine: "SKIP " + j + " (full tier not selected)"},
			gateCase{name: j + "=skipped/FULL_TIER=true", fullTier: "true", results: map[string]string{j: "skipped"}, wantExit: 1, wantLine: "FAIL " + j + " (skipped)"},
		)
	}
	for _, j := range nightlyTier {
		for _, ft := range []string{"true", "false"} {
			cases = append(cases, gateCase{name: j + "=skipped/NIGHTLY=false/FULL_TIER=" + ft, fullTier: ft, results: map[string]string{j: "skipped"}, wantLine: "SKIP " + j + " (nightly and dispatch only)"})
		}
		cases = append(cases, gateCase{name: j + "=skipped/NIGHTLY=true", fullTier: "true", nightly: "true", results: map[string]string{j: "skipped"}, wantExit: 1, wantLine: "FAIL " + j + " (skipped)"})
	}
	for _, ft := range []string{"true", "false"} {
		for _, j := range append(append(append([]string{}, prTier...), codeTier...), scopedTier...) {
			cases = append(cases, gateCase{name: j + "=skipped/FULL_TIER=" + ft, fullTier: ft, results: map[string]string{j: "skipped"}, wantExit: 1, wantLine: "FAIL " + j + " (skipped)"})
		}
		for _, j := range allJobs() {
			for _, r := range []string{"failure", "cancelled", ""} { //nolint:misspell // the runner's spelling, not prose
				shown := r
				if r == "" {
					shown = "<unreadable>"
				}
				cases = append(cases, gateCase{name: j + "=" + shown + "/FULL_TIER=" + ft, fullTier: ft, results: map[string]string{j: r}, wantExit: 1, wantLine: "FAIL " + j + " (" + shown + ")"})
			}
		}
	}
	// A code job may skip on a docs-only PR, a scoped job when nothing matched, and every non-nightly job on a proved tree; a refused run fails.
	for _, j := range codeTier {
		cases = append(cases,
			gateCase{name: j + "=skipped/docs-only", fullTier: "false", results: map[string]string{j: "skipped"}, env: map[string]string{"DOCS_ONLY": "true"}, wantLine: "SKIP " + j + " (docs-only pull request)"},
			gateCase{name: j + "=skipped/lint-gates unselected", fullTier: "false", results: map[string]string{j: "skipped"}, env: map[string]string{"LINT_GATES_SEL": "false"}, wantExit: 1, wantLine: "FAIL " + j + " (skipped)"},
		)
	}
	for _, j := range scopedTier {
		cases = append(cases,
			gateCase{name: j + "=skipped/lint-gates unselected", fullTier: "false", results: map[string]string{j: "skipped"}, env: map[string]string{"LINT_GATES_SEL": "false"}, wantLine: "SKIP " + j + " (no changed file matches LINT_GATES_PATTERN)"},
			gateCase{name: j + "=skipped/docs-only", fullTier: "false", results: map[string]string{j: "skipped"}, env: map[string]string{"DOCS_ONLY": "true"}, wantExit: 1, wantLine: "FAIL " + j + " (skipped)"},
		)
	}
	// A pull job (Merged Tree) runs on a pull_request only: its skip passes on
	// a push, merge_group, schedule or dispatch run (PULL=false) and fails on a
	// pull request, as does any real failure on either.
	for _, j := range pullTier {
		for _, ft := range []string{"true", "false"} {
			cases = append(cases,
				gateCase{name: j + "=skipped/push, merge_group/FULL_TIER=" + ft, fullTier: ft, results: map[string]string{j: "skipped"}, wantLine: "SKIP " + j + " (pull request only)"},
				gateCase{name: j + "=skipped/pull_request/FULL_TIER=" + ft, fullTier: ft, results: map[string]string{j: "skipped"}, env: map[string]string{"PULL": "true"}, wantExit: 1, wantLine: "FAIL " + j + " (skipped)"},
				gateCase{name: j + "=failure/pull_request/FULL_TIER=" + ft, fullTier: ft, results: map[string]string{j: "failure"}, env: map[string]string{"PULL": "true"}, wantExit: 1, wantLine: "FAIL " + j + " (failure)"},
			)
		}
		cases = append(cases,
			gateCase{name: j + "=skipped/pull_request docs-only", fullTier: "false", results: map[string]string{j: "skipped"}, env: map[string]string{"PULL": "true", "DOCS_ONLY": "true"}, wantExit: 1, wantLine: "FAIL " + j + " (skipped)"},
			gateCase{name: j + "=skipped/schedule", fullTier: "true", nightly: "true", results: map[string]string{j: "skipped"}, env: map[string]string{"SCHEDULE": "true"}, wantLine: "SKIP " + j + " (pull request only)"},
		)
	}
	for _, j := range prTier {
		cases = append(cases, gateCase{name: j + "=skipped/docs-only", fullTier: "false", results: map[string]string{j: "skipped"}, env: map[string]string{"DOCS_ONLY": "true", "LINT_GATES_SEL": "false"}, wantExit: 1, wantLine: "FAIL " + j + " (skipped)"})
	}
	proven := map[string]string{"SCHEDULE_GUARD": "proven", "PROOF": "4242"}
	for _, j := range allJobs() {
		if j == "preflight" || contains(nightlyTier, j) || contains(onceTier, j) {
			continue
		}
		cases = append(cases, gateCase{name: j + "=skipped/proven", fullTier: "true", results: map[string]string{j: "skipped"}, env: proven, wantLine: "SKIP " + j + " (tree proven by run 4242)"})
	}
	// v1.85.0: a once job's skip (a registry hit, a pool run) passes on every
	// event; its failure fails (the allJobs failure cases above).
	for _, j := range onceTier {
		for _, c := range []struct {
			name, fullTier, nightly string
			env                     map[string]string
		}{
			{"pull request", "false", "", nil},
			{"docs-only", "false", "", map[string]string{"DOCS_ONLY": "true"}},
			{"full tier", "true", "", nil},
			{"schedule", "true", "true", map[string]string{"SCHEDULE": "true"}},
			{"proven", "true", "", proven},
		} {
			cases = append(cases, gateCase{name: j + "=skipped/" + c.name, fullTier: c.fullTier, nightly: c.nightly, results: map[string]string{j: "skipped"}, env: c.env,
				wantLine: "SKIP " + j + " (the image came from the registry, or this run's jobs build it on their pool hosts)"})
		}
	}
	for _, j := range nightlyTier {
		cases = append(cases, gateCase{name: j + "=skipped/proven/NIGHTLY=true", fullTier: "true", nightly: "true", results: map[string]string{j: "skipped"}, env: proven, wantExit: 1, wantLine: "FAIL " + j + " (skipped)"})
	}
	cases = append(cases,
		gateCase{name: "proven without a proof", fullTier: "true", results: map[string]string{"integration": "skipped"}, env: map[string]string{"SCHEDULE_GUARD": "proven"}, wantExit: 1, wantLine: "FAIL integration (skipped)"},
		// v1.80: the merge queue skips a job whose tree a pull_request run proved.
		gateCase{name: "merge queue proven", fullTier: "true", results: map[string]string{"integration": "skipped"}, env: map[string]string{"QUEUE": "true", "MQ_SKIP": ",integration,", "MQ_PROOF": "4242"}, wantLine: "SKIP integration (tree tested by pull_request run 4242)"},
		gateCase{name: "merge queue skip without a proof", fullTier: "true", results: map[string]string{"integration": "skipped"}, env: map[string]string{"QUEUE": "true", "MQ_SKIP": ",integration,"}, wantExit: 1, wantLine: "FAIL integration (skipped)"},
		gateCase{name: "merge queue proof off the queue", fullTier: "true", results: map[string]string{"integration": "skipped"}, env: map[string]string{"MQ_SKIP": ",integration,", "MQ_PROOF": "4242"}, wantExit: 1, wantLine: "FAIL integration (skipped)"},
		gateCase{name: "merge queue proof names another job", fullTier: "true", results: map[string]string{"integration": "skipped"}, env: map[string]string{"QUEUE": "true", "MQ_SKIP": ",lint,", "MQ_PROOF": "4242"}, wantExit: 1, wantLine: "FAIL integration (skipped)"},
		// v1.80: gitleaks scans a diff, so it runs on pull_request and merge_group only.
		gateCase{name: "gitleaks=skipped/push", fullTier: "true", results: map[string]string{"gitleaks": "skipped"}, env: map[string]string{"DIFF_EVENT": "false"}, wantLine: "SKIP gitleaks (pull_request and merge_group only)"},
		gateCase{name: "gitleaks=skipped/pull_request", fullTier: "false", results: map[string]string{"gitleaks": "skipped"}, wantExit: 1, wantLine: "FAIL gitleaks (skipped)"},
		gateCase{name: "gitleaks=failure/push", fullTier: "true", results: map[string]string{"gitleaks": "failure"}, env: map[string]string{"DIFF_EVENT": "false"}, wantExit: 1, wantLine: "FAIL gitleaks (failure)"},
		gateCase{name: "refused", fullTier: "false", env: map[string]string{"SCHEDULE_GUARD": "refused"}, wantExit: 1, wantLine: "FAIL schedule-guard (refused: a workflow_dispatch off main or a PR from lane-ckpt/*; see its log)"},
		gateCase{name: "schedule unreadable", fullTier: "true", nightly: "true", env: map[string]string{"SCHEDULE": "true", "SCHEDULE_GUARD": "unreadable"}, wantExit: 1, wantLine: "FAIL schedule-guard (verdict 'unreadable': the bigdisk jobs skipped because the guard could not read the API; see its log)"},
		gateCase{name: "schedule run", fullTier: "true", nightly: "true", env: map[string]string{"SCHEDULE": "true"}},
	)
	for _, ft := range []string{"", "TRUE", "1", "yes"} {
		cases = append(cases, gateCase{name: "FULL_TIER=" + ft, fullTier: ft, wantExit: 1, wantLine: "FAIL FULL_TIER is '" + ft + "', neither true nor false"})
	}
	for _, n := range []string{"TRUE", "1", "yes"} {
		cases = append(cases, gateCase{name: "NIGHTLY=" + n, fullTier: "true", nightly: n, wantExit: 1, wantLine: "FAIL NIGHTLY is '" + n + "', neither true nor false"})
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			results := map[string]string{}
			for _, j := range allJobs() {
				results[j] = "success"
			}
			for j, r := range c.results {
				results[j] = r
			}
			nightly := c.nightly
			if nightly == "" {
				nightly = "false"
			}
			code, out := runGateEnv(t, gateScript(t, results), c.fullTier, nightly, "false", c.env)
			if code != c.wantExit {
				t.Errorf("exit %d, want %d; output:\n%s", code, c.wantExit, out)
			}
			if c.wantLine != "" && !containsLine(out, c.wantLine) {
				t.Errorf("output lacks the line %q:\n%s", c.wantLine, out)
			}
			if c.wantLine == "" && c.wantExit != 0 {
				t.Error("a refused case names no line it wants")
			}
			if c.wantExit == 0 && strings.Contains("\n"+out, "\nFAIL ") {
				t.Errorf("the gate passed and printed a FAIL line:\n%s", out)
			}
		})
	}
}

// The two steps of CI Gate (ci-template v1.70) and their conditions.
const (
	gateHeldStep       = "Report a held run (v1.70)"
	gateHeldIf         = "${{ github.event_name == 'pull_request' && needs.preflight.result == 'success' && needs.preflight.outputs.verdict == 'held' }}"
	gateFailClosedStep = "Fail closed on any non-success"
	gateFailClosedIf   = "${{ steps.held.outcome == 'skipped' }}"
)

// TestCIGateReportsAHeldRun (ci-template v1.70): CI Gate's first step,
// `Report a held run (v1.70)`, runs only on a pull_request run whose
// preflight succeeded with verdict `held` (a draft, a conflict with the base
// or the needs-owner label). It prints the HELD reason and passes only when
// CI_MERGE_QUEUE is `true`, the merge queue's run guarding main; otherwise it
// fails, so an approved PR with a hold never merges with no job run. The
// fail-closed step runs only when the held step skipped and has no held
// branch: a `held` verdict reaching it fails on its skipped jobs.
func TestCIGateReportsAHeldRun(t *testing.T) {
	gate := job(t, readFile(t, ".github/workflows/ci.yml"), "ci-gate")
	held := stepBlock(t, gate, gateHeldStep)
	if !strings.Contains(held, "\n        id: held\n") {
		t.Errorf("%q has no `id: held`, which the fail-closed step's if reads", gateHeldStep)
	}
	if !strings.Contains(held, "\n        if: "+gateHeldIf+"\n") {
		t.Errorf("%q does not run on exactly if %s", gateHeldStep, gateHeldIf)
	}
	for _, env := range []string{"HOLD_REASON: ${{ needs.preflight.outputs.hold }}", "MERGE_QUEUE: ${{ vars.CI_MERGE_QUEUE }}"} {
		if !strings.Contains(held, "\n          "+env+"\n") {
			t.Errorf("%q lacks env %s", gateHeldStep, env)
		}
	}
	if !strings.Contains(stepBlock(t, gate, gateFailClosedStep), "\n        if: "+gateFailClosedIf+"   # v1.70\n") {
		t.Errorf("%q does not run on exactly if %s", gateFailClosedStep, gateFailClosedIf)
	}
	if strings.Index(gate, "- name: "+gateHeldStep) > strings.Index(gate, "- name: "+gateFailClosedStep) {
		t.Errorf("%q is not CI Gate's step before %q", gateHeldStep, gateFailClosedStep)
	}

	script := runScript(t, held)
	for _, c := range []struct {
		queue    string
		wantExit int
		want     string
	}{
		{"true", 0, "the merge queue's run builds this PR"},
		{"", 1, "CI Gate is not success"},
		{"false", 1, "CI Gate is not success"},
	} {
		code, out := runHeldStep(t, script, map[string]string{"HOLD_REASON": "label needs-owner", "MERGE_QUEUE": c.queue})
		if code != c.wantExit || !strings.HasPrefix(strings.TrimSpace(out), "HELD label needs-owner:") || !strings.Contains(out, c.want) {
			t.Errorf("a held run with CI_MERGE_QUEUE %q: exit %d, output %q; want exit %d, a HELD line naming the hold and %q", c.queue, code, out, c.wantExit, c.want)
		}
	}
	if code, out := runHeldStep(t, script, map[string]string{"MERGE_QUEUE": "true"}); code != 0 || !strings.HasPrefix(strings.TrimSpace(out), "HELD held by preflight:") {
		t.Errorf("a held run with no reason: exit %d, output %q; want exit 0 and `HELD held by preflight:`", code, out)
	}

	skipped := map[string]string{}
	for _, j := range allJobs() {
		skipped[j] = "skipped"
	}
	skipped["preflight"] = "success"
	for _, draft := range []string{"false", "true"} {
		code, out := runGateEnv(t, gateScript(t, skipped), "false", "false", draft, map[string]string{"SCHEDULE_GUARD": "held"})
		if code == 0 || strings.Contains(out, "HELD") {
			t.Errorf("a held verdict reaching the fail-closed step (draft %s): exit %d, output %q; want a failure and no HELD line", draft, code, out)
		}
	}
}

// runHeldStep runs the held step's script with env as its environment.
func runHeldStep(t *testing.T, script string, env map[string]string) (int, string) {
	t.Helper()
	var vars []string
	for k, v := range env {
		vars = append(vars, k+"="+v)
	}
	return runStepScript(t, script, vars)
}

// allJobs is every job CI Gate needs, over every tier.
func allJobs() []string {
	var all []string
	for _, tier := range [][]string{prTier, pullTier, codeTier, scopedTier, fullTier, nightlyTier, diffTier, onceTier} {
		all = append(all, tier...)
	}
	return all
}

func containsLine(out, want string) bool {
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimSpace(l) == want {
			return true
		}
	}
	return false
}
