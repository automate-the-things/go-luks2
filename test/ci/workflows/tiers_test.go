// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/test/internal/labstrings"
)

// Tests for ci.yml's tiers, including the `code` (skipped on docs-only PRs) and `scoped` (lint-gates, skipped outside LINT_GATES_PATTERN) PR-tier tags.
var (
	prTier = []string{"preflight", "lint", "test-race"}
	// pullTier runs on a pull_request only (pullJobIf); a skip on push,
	// merge_group, schedule or dispatch passes CI Gate (`pull`).
	pullTier = []string{"merge-check"}
	// codeTier: v1.85.0 adds integration-image, which runs wherever image does.
	codeTier   = []string{"image", "template-harness", "integration-image"}
	scopedTier = []string{} // v1.78 (pilot): Lint Gates are steps of lint
	// fullTier carries CI_FULL_TIER's condition (fullJobIf): since ci-template
	// v1.67 a pull_request runs it only when it carries ci:full, and the merge
	// queue's merge_group run always does. integration is the three-shard
	// matrix (one result); integration-coverage gates the shards' combined
	// coverage and carries integration's tier.
	fullTier    = []string{"fips", "integration", "integration-coverage"}
	nightlyTier = []string{"soak"}
	// diffTier runs on pull_request and merge_group only (diffJobIf,
	// ci-template v1.80's gitleaks); a skip on any other event passes CI
	// Gate (`diff`).
	diffTier = []string{"gitleaks"}
	// onceTier builds an image only when the run found none to pull
	// (ci-template v1.85.0): a skip passes CI Gate, a failure fails it.
	onceTier = []string{"toolchain"}
	// mqProofJobs are the jobs a merge_group run skips when a green
	// pull_request run of the same tree proved them (ci-template v1.80): each
	// carries mqSkipTerm with its own id, and preflight's MQ_PROOF_JOBS names
	// each once. go-luks2 has no lint-gates job (Lint Gates are steps of
	// lint) and adds integration-coverage, which needs the integration
	// shards; test-race, fips and merge-check are never proven.
	mqProofJobs = []string{"lint", "image", "template-harness", "integration", "integration-image", "integration-coverage", "gitleaks"}
)

// outsideGate names the jobs CI Gate neither needs nor checks: the
// ci-template v1.81 failure-issue caller, which needs CI Gate itself and is
// held to its own exact shape by TestCIFailureIssueCallerShape, and
// ci-template v1.86.0's queue-sweep (merge_group only, API calls), which
// judges the queue, not the run. ci.yml has no schedule trigger, so it has
// no affected-audit job.
var outsideGate = map[string]bool{"failure-issue": true, "queue-sweep": true}

// mainOnly names the jobs that run on a push or dispatch on main only and
// that CI Gate neither needs nor checks: ci-template v1.85.0's
// publish-integration-image, the integration image's one writer, held to
// publishIntegrationImageIf by TestCIGateTiersMatchTheJobs.
var mainOnly = map[string]bool{"publish-integration-image": true}

// hostedOnly names the ci.yml jobs that run GitHub-hosted on every event
// (ci-template v1.85.0): the toolchain job, whose handover a pool job never
// downloads, and the integration image's publisher.
var hostedOnly = map[string]bool{"toolchain": true, "publish-integration-image": true}

// failureIssueJob matches the failure-issue job of ci.yml.
var failureIssueJob = regexp.MustCompile(`(?m)^  failure-issue:\n(?:(?:    |      |\n).*\n)*`)

// TestCIFailureIssueCallerShape: the one job outside CI Gate is the
// ci-template v1.81 failure-issue caller, exactly: scheduled github.com runs
// only, the local reusable workflow, needs that include ci-gate, ci-gate as
// its gate-job, no runs-on or steps of its own, and no CI Gate check line.
func TestCIFailureIssueCallerShape(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	text := failureIssueJob.FindString(ci)
	if text == "" {
		t.Fatal("ci.yml has no failure-issue job")
	}
	for _, line := range []string{
		"    if: ${{ always() && github.server_url == 'https://github.com' && github.event_name == 'schedule' }}\n",
		"    uses: ./.github/workflows/failure-issue.yml\n",
		"      needs: ${{ toJSON(needs) }}\n",
		"      gate-job: ci-gate\n",
	} {
		if !strings.Contains(text, line) {
			t.Errorf("the failure-issue job lacks %q:\n%s", line, text)
		}
	}
	if !regexp.MustCompile(`(?m)^    needs: \[[^\]]*\bci-gate\b[^\]]*\](\s+#.*)?$`).MatchString(text) {
		t.Errorf("the failure-issue job does not need ci-gate:\n%s", text)
	}
	for _, key := range []string{"runs-on:", "steps:"} {
		if strings.Contains(text, key) {
			t.Errorf("the failure-issue caller has %s of its own:\n%s", key, text)
		}
	}
	if strings.Contains(ci, "check failure-issue") {
		t.Error("CI Gate checks failure-issue, which runs after it")
	}
	if contains(needs(t, job(t, ci, "ci-gate")), "failure-issue") {
		t.Error("CI Gate needs failure-issue, which needs CI Gate")
	}
}

// mqSkipTerm is the `if:` term by which a merge_group run skips job id on
// a green pull_request run of the same tree (ci-template v1.80).
func mqSkipTerm(id string) string {
	return " && !contains(needs.preflight.outputs.mq_skip, '," + id + ",')"
}

var (
	jobIf = regexp.MustCompile(`(?m)^    if: (.*)$`)
	// trailingComment is a YAML comment after a job's `if:` value.
	trailingComment = regexp.MustCompile(`\s+#.*$`)
	jobName         = regexp.MustCompile(`(?m)^    name: (.*)$`)
	prTypes         = regexp.MustCompile(`(?m)^  pull_request:\n    branches: \[main\]\n(?:    #.*\n)*    types: \[(.*)\]$`)
	fullTierEn      = regexp.MustCompile(`(?m)^          FULL_TIER: \$\{\{ (.*) \}\}$`)
	scheduleOn      = regexp.MustCompile(`(?m)^\s*schedule:`)
	// jobRunsOn matches a job's own runs-on line.
	jobRunsOn = regexp.MustCompile(`(?m)^    runs-on: (.+)$`)
)

func jobIfOf(t *testing.T, jobText string) string {
	t.Helper()
	m := jobIf.FindStringSubmatch(jobText)
	if m == nil {
		return ""
	}
	return trailingComment.ReplaceAllString(m[1], "")
}

func sameSet(a, b []string) bool {
	a, b = append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, ",") == strings.Join(b, ",")
}

// TestOnlyNightlyIsScheduled: only nightly.yml (`45 5 * * *`) and codeql.yml (`23 2 * * 1`) have a schedule, each with workflow_dispatch.
func TestOnlyNightlyIsScheduled(t *testing.T) {
	// Each scheduled workflow and its one cron. codeql.yml (codeql-template
	// v1.2) runs weekly at a minute and hour no other schedule here uses.
	want := map[string]string{
		"nightly.yml": "45 5 * * *",
		"codeql.yml":  "23 2 * * 1",
	}
	cronLine := regexp.MustCompile(`(?m)^\s*-\s*cron:\s*['"]?([^'"\n#]*?)['"]?\s*(?:#.*)?$`)
	dispatchOn := regexp.MustCompile(`(?m)^  workflow_dispatch:`)
	entries, err := os.ReadDir(filepath.Join(repoRoot(t), ".github", "workflows"))
	if err != nil {
		t.Fatal(err)
	}
	var scheduled []string
	seen := map[string]bool{}
	slots := map[string]string{}
	for _, e := range entries {
		f := ".github/workflows/" + e.Name()
		body := readFile(t, f)
		wantCron, ok := want[e.Name()]
		if ok {
			seen[e.Name()] = true
			if n := len(scheduleOn.FindAllString(body, -1)); n != 1 {
				t.Errorf("%s: %d schedule: triggers, want 1", e.Name(), n)
			}
			crons := cronLine.FindAllStringSubmatch(body, -1)
			if len(crons) != 1 || crons[0][1] != wantCron {
				var got []string
				for _, c := range crons {
					got = append(got, c[1])
				}
				t.Errorf("%s: cron %q, want exactly [%q]", e.Name(), got, wantCron)
			}
			if !dispatchOn.MatchString(body) {
				t.Errorf("%s: no workflow_dispatch trigger, want it kept", e.Name())
			}
			// No two scheduled workflows share a minute and hour.
			if fields := strings.Fields(wantCron); len(fields) >= 2 {
				slot := fields[0] + " " + fields[1]
				if other, dup := slots[slot]; dup {
					t.Errorf("%s and %s share the minute and hour %q", other, e.Name(), slot)
				}
				slots[slot] = e.Name()
			}
			continue
		}
		if n := len(scheduleOn.FindAllString(body, -1)); n > 0 {
			scheduled = append(scheduled, fmt.Sprintf("%s:%d", e.Name(), n))
		}
	}
	for name := range want {
		if seen[name] {
			continue
		}
		// The published tree strips codeql.yml (export-ignore); a workflow no
		// strip-at-publish rule names must be in every tree.
		stripped, err := strippedAtPublish(".github/workflows/" + name)
		if err != nil {
			t.Fatalf("matching %s against the strip-at-publish rules: %v", name, err)
		}
		if !stripped {
			t.Errorf("%s not found", name)
		}
	}
	if len(scheduled) > 0 {
		t.Errorf("schedule: triggers %v outside %v, want none", scheduled, want)
	}
}

// onBlock returns the lines of a workflow's top-level `on:` mapping, without
// comments and blank lines.
func onBlock(t *testing.T, body string) []string {
	t.Helper()
	var out []string
	in := false
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if !in {
			in = line == "on:"
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			break
		}
		out = append(out, line)
	}
	if !in {
		t.Fatalf("no top-level on: mapping")
	}
	return out
}

// ci-template v1.64 and code-review template v5.14.0 (#528): the merge queue.
// ci.yml and code-review.yml take merge_group with exactly
// types: [checks_requested], and neither has a schedule trigger (#341).
func TestMergeGroupTrigger(t *testing.T) {
	for _, f := range []string{".github/workflows/ci.yml", ".github/workflows/code-review.yml"} {
		// The published tree strips code-review.yml (export-ignore); ci.yml is always checked.
		text, ok := readUnlessStripped(t, f)
		if !ok {
			continue
		}
		lines := onBlock(t, text)
		var mg []string
		for i, line := range lines {
			if strings.HasPrefix(line, "  schedule:") {
				t.Errorf("%s: on: has a schedule trigger, want none (#341)", f)
			}
			if line != "  merge_group:" {
				continue
			}
			for _, sub := range lines[i+1:] {
				if !strings.HasPrefix(sub, "    ") {
					break
				}
				mg = append(mg, strings.TrimSpace(sub))
			}
		}
		if len(mg) != 1 || mg[0] != "types: [checks_requested]" {
			t.Errorf("%s: merge_group trigger %q, want [\"types: [checks_requested]\"]", f, mg)
		}
	}
}

// TestMainRunsCancelPerEvent: a push to main is grouped by its own sha, other main runs one group per event, elsewhere one per ref; a newer run cancels an older one except on push, merge_group and schedule (ci-template v1.81).
func TestMainRunsCancelPerEvent(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	m := regexp.MustCompile(`(?m)^concurrency:\n((?:  .*\n)+)`).FindStringSubmatch(ci)
	if m == nil {
		t.Fatal("ci.yml has no workflow-level concurrency block")
	}
	want := "  group: ${{ github.workflow }}-${{ github.event_name == 'schedule' && format('schedule-{0}', github.repository) || github.ref == 'refs/heads/main' && github.event_name == 'push' && format('main-push-{0}', github.sha) || github.ref == 'refs/heads/main' && format('main-{0}', github.event_name) || github.ref }}\n" +
		"  cancel-in-progress: ${{ github.event_name != 'push' && github.event_name != 'merge_group' && github.event_name != 'schedule' }}\n"
	if m[1] != want {
		t.Errorf("ci.yml's concurrency block is\n%s\nwant a sha group per main push and one main group per other event\n%s", m[1], want)
	}
}

// TestJobNamesAreLiteral: job names contain no expressions, since Gitea posts them verbatim as status contexts.
// The one exception is codeql.yml's matrix job, named per language: CodeQL is
// not a required check and stays out of CI Gate, so no status context pins it.
func TestJobNamesAreLiteral(t *testing.T) {
	matrixNames := map[string]string{
		".github/workflows/codeql.yml": "CodeQL (${{ matrix.language }})",
	}
	for _, f := range workflowFiles(t) {
		for _, m := range jobName.FindAllStringSubmatch(readFile(t, rel(t, f)), -1) {
			if matrixNames[rel(t, f)] == m[1] {
				continue
			}
			if strings.Contains(m[1], "${{") {
				t.Errorf("%s: job name %q is an expression", rel(t, f), m[1])
			}
		}
	}
	ci := readFile(t, ".github/workflows/ci.yml")
	if m := jobName.FindStringSubmatch(job(t, ci, "ci-gate")); m == nil || m[1] != "CI Gate" {
		t.Error(`job gate is not literally named "CI Gate"`)
	}
}

// hostedRunner is the runs-on of every ci.yml job: GitHub-hosted ubuntu-latest.
const hostedRunner = "ubuntu-latest"

// retiredLabels are self-hosted runner labels no longer in use; neither workflows nor .github/actionlint.yaml name them.
var retiredLabels = []string{"bigdisk", "ci-gate", "batch", "bigdisk-docker"}

// TestCIGateRunsOnTheSelectedRunner: CI Gate runs on ci-template v1.54's
// `runner` output form. It still takes no checkout and no action: the gate is
// one run step that reads needs.
func TestCIGateRunsOnTheSelectedRunner(t *testing.T) {
	gate := job(t, readFile(t, ".github/workflows/ci.yml"), "ci-gate")
	if got := jobRunsOn.FindAllStringSubmatch(gate, -1); len(got) != 1 || got[0][1] != selectRunsOnGate+selectRunsOnNote {
		t.Errorf("CI Gate runs on %v, want %s", got, selectRunsOnGate+selectRunsOnNote)
	}
	if strings.Contains(gate, "actions/checkout") {
		t.Error("CI Gate checks out the repository; the gate is one run step")
	}
	if regexp.MustCompile(`(?m)^\s*(-\s+)?uses:`).MatchString(gate) {
		t.Error("CI Gate has a uses: step; the gate is one run step")
	}
}

// freeDiskStep is the step a job that needs more disk than a toolchain-only
// job runs on a hosted runner (stock free disk about 14 GB): ci-template
// v1.86.0's ci-free-disk.sh v1, here `make ci-free-disk` (#211), started in
// the background after the LAN mask; freeDiskWait waits for it before the
// job takes or builds an image.
const (
	freeDiskStep = "Free the hosted runner's disk in the background (v1.86.0)"
	freeDiskWait = "Wait for the freed disk (v1.86.0)"
)

// freeDiskThresholds maps each job that runs freeDiskStep to its threshold in
// GB, the default of its CI_FREE_DISK_MIN_GB: the job's estimated need plus a
// margin. image builds both devcontainer
// images; integration and soak build them and run the suite under compose;
// integration-coverage builds the toolchain image. The jobs that only build
// the toolchain image and run Go in it (lint, merge-check, test-race, fips)
// fit the stock disk and carry no such step.
var freeDiskThresholds = map[string]int{
	"image":                16,
	"integration-image":    16,
	"integration":          12,
	"integration-coverage": 10,
	"soak":                 12,
}

// TestEveryCIJobRunsOnTheSelectedPool: every ci.yml job runs on its
// ci-template v1.66 runs-on line (TestCIJobsRunOnTheV166Selection pins each).
// Every job in freeDiskThresholds frees the runner's disk first, on
// github.com and a GitHub-hosted runner only, before any image build.
func TestEveryCIJobRunsOnTheSelectedPool(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	for _, id := range jobIDs(t, ci) {
		if outsideGate[id] {
			continue // a reusable-workflow caller has no runs-on; TestCIFailureIssueCallerShape
		}
		got := jobRunsOn.FindAllStringSubmatch(job(t, ci, id), -1)
		if id == "preflight" && len(got) == 1 && isPreflightTemplateRunsOn(t, ".github/workflows/ci.yml", ci, got[0][1]) {
			continue // v1.76: ubuntu-latest on every event
		}
		if (id == "template-harness" || id == "gitleaks") && len(got) == 1 && isTemplateHarnessRunsOn(t, ".github/workflows/ci.yml", ci, got[0][1]) {
			continue // v1.78: ubuntu-latest (python3) on every event
		}
		if hostedOnly[id] {
			if len(got) != 1 || got[0][1] != hostedRunner {
				t.Errorf("job %s runs on %v, want %s (ci-template v1.85.0: GitHub-hosted only)", id, got, hostedRunner)
			}
			continue
		}
		if len(got) != 1 || got[0][1] != selectRunsOn(id)+selectRunsOnNote {
			t.Errorf("job %s runs on %v, want %s (ci-template v1.66)", id, got, selectRunsOn(id)+selectRunsOnNote)
		}
	}
	for id := range freeDiskThresholds {
		j := job(t, ci, id)
		free := strings.Index(j, "- name: "+freeDiskStep+"\n")
		wait := strings.Index(j, "- name: "+freeDiskWait+"\n")
		if free < 0 || wait < 0 {
			t.Errorf("job %s needs more than the stock disk and lacks its %q or %q step", id, freeDiskStep, freeDiskWait)
			continue
		}
		if wait < free {
			t.Errorf("job %s waits for the freed disk before it starts freeing it", id)
		}
		heavy := []string{"make docker-build", "ci-image-cache-pull", "actions/download-artifact"}
		if id == "integration-image" {
			// The template takes the toolchain image, which fits the stock
			// disk, while the disk is freed and waits before the build.
			heavy = heavy[:1]
		}
		for _, image := range heavy {
			if at := strings.Index(j, image); at >= 0 && at < wait {
				t.Errorf("job %s runs %s before %q", id, image, freeDiskWait)
			}
		}
		// ci-free-disk acts on a GitHub-hosted runner only (RUNNER_ENVIRONMENT).
		block, _, _ := strings.Cut(j[wait:], "\n\n")
		if !strings.Contains(block, "run: make ci-free-disk FREE_DISK=wait") {
			t.Errorf("job %s's %q step does not run make ci-free-disk FREE_DISK=wait:\n%s", id, freeDiskWait, block)
		}
	}
}

// TestFreeRunnerDiskOnlyUnderTheJobsNeed pins the disk gate: only the jobs in
// freeDiskThresholds carry freeDiskStep and freeDiskWait, once each, and the
// start step runs `make ci-free-disk FREE_DISK=start` with the job's own
// threshold as CI_FREE_DISK_MIN_GB's default (the recipe deletes nothing at
// that free space or more). Neither step masks a failure: no
// continue-on-error, so a job that runs out of disk fails.
func TestFreeRunnerDiskOnlyUnderTheJobsNeed(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	steps := 0
	for _, id := range jobIDs(t, ci) {
		j := job(t, ci, id)
		free := strings.Index(j, "- name: "+freeDiskStep+"\n")
		want, listed := freeDiskThresholds[id]
		if free < 0 {
			continue // a listed job without the step fails TestEveryCIJobRunsOnTheSelectedPool
		}
		if !listed {
			t.Errorf("job %s has a %q step but is not in freeDiskThresholds: it fits the stock disk", id, freeDiskStep)
			continue
		}
		steps++
		block, _, _ := strings.Cut(j[free:], "\n\n")
		wait := strings.Index(j, "- name: "+freeDiskWait+"\n")
		waitBlock := ""
		if wait >= 0 {
			waitBlock, _, _ = strings.Cut(j[wait:], "\n\n")
		}
		switch {
		case strings.Count(j, "- name: "+freeDiskStep+"\n") != 1 || strings.Count(j, "- name: "+freeDiskWait+"\n") != 1:
			t.Errorf("job %s carries %q and %q other than once each", id, freeDiskStep, freeDiskWait)
		case !strings.Contains(block, "run: make ci-free-disk FREE_DISK=start"):
			t.Errorf("job %s's %q step does not run make ci-free-disk FREE_DISK=start:\n%s", id, freeDiskStep, block)
		case !strings.Contains(block, fmt.Sprintf("CI_FREE_DISK_MIN_GB: ${{ vars.CI_FREE_DISK_MIN_GB || '%d' }}", want)):
			t.Errorf("job %s's %q step has no %dG default threshold:\n%s", id, freeDiskStep, want, block)
		case strings.Contains(block, "continue-on-error") || strings.Contains(waitBlock, "continue-on-error"):
			t.Errorf("job %s's disk steps mask a failure:\n%s\n%s", id, block, waitBlock)
		}
	}
	if steps != len(freeDiskThresholds) {
		t.Errorf("ci.yml has %d %q steps, want %d (one per job in freeDiskThresholds)", steps, freeDiskStep, len(freeDiskThresholds))
	}
}

// TestNoRetiredRunnerLabel: no workflow uses a retired label, and actionlint.yaml does not accept one.
func TestNoRetiredRunnerLabel(t *testing.T) {
	for _, f := range workflowFiles(t) {
		text := readFile(t, rel(t, f))
		for _, m := range jobRunsOn.FindAllStringSubmatch(text, -1) {
			if isPreflightTemplateRunsOn(t, rel(t, f), text, m[1]) || isTemplateHarnessRunsOn(t, rel(t, f), text, m[1]) {
				continue
			}
			if rel(t, f) == ".github/workflows/ci.yml" && (m[1] == selectRunsOnDocker+selectRunsOnNote || m[1] == selectRunsOnGate+selectRunsOnNote) {
				continue // ci-template v1.54's selection; each job's form is pinned by TestCIJobsRunOnTheV154Selection
			}
			if l, ok := retiredRunsOnLabel(m[1]); ok {
				t.Errorf("%s runs a job on the retired label %s: %s", rel(t, f), l, m[1])
			}
		}
	}
	al := readFile(t, ".github/actionlint.yaml")
	for _, l := range retiredLabels {
		if regexp.MustCompile(`(?m)^    - ` + regexp.QuoteMeta(l) + `$`).MatchString(al) {
			t.Errorf(".github/actionlint.yaml still lists the retired label %s", l)
		}
	}
}

// isPreflightTemplateRunsOn reports whether a runs-on value is ci-template
// v1.76's preflight form on ci.yml's preflight job, held once in the file:
// ubuntu-latest on every event (v1.76 (b)). Every other job reads v1.54's
// selection forms.
func isPreflightTemplateRunsOn(t *testing.T, path, workflow, value string) bool {
	t.Helper()
	if path != ".github/workflows/ci.yml" || value != preflightRunsOnV176 {
		return false
	}
	line := "    runs-on: " + value + "\n"
	return strings.Count(workflow, line) == 1 && strings.Contains(job(t, workflow, "preflight"), line)
}

// isTemplateHarnessRunsOn reports whether value is ci-template v1.78's
// template-harness runs-on or v1.80's gitleaks one (the same expression),
// each held once in ci.yml and by its own job: its
// off-github.com arm names `batch`, which a job on github.com never takes.
func isTemplateHarnessRunsOn(t *testing.T, path, workflow, value string) bool {
	t.Helper()
	if path != ".github/workflows/ci.yml" {
		return false
	}
	id := map[string]string{templateHarnessRunsOnV178: "template-harness", gitleaksRunsOnV180: "gitleaks"}[value]
	if id == "" {
		return false
	}
	line := "    runs-on: " + value + "\n"
	return strings.Count(workflow, line) == 1 && strings.Contains(job(t, workflow, id), line)
}

// serverURLArms matches a runs-on value choosing its label by forge: github.com first, Gitea second.
var serverURLArms = regexp.MustCompile(`^\$\{\{ github\.server_url == 'https://github\.com' && '([^']*)' \|\| '([^']*)' \}\}$`)

// retiredRunsOnLabel reports the retired label a runs-on value would run
// on. For a server_url conditional only the github.com arm is checked;
// every other value is checked whole: a label counts as the bare value, in single
// quotes, or in double quotes (an element of a fromJSON array).
func retiredRunsOnLabel(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if m := serverURLArms.FindStringSubmatch(v); m != nil {
		v = m[1]
	}
	fields := strings.Fields(v)
	for _, l := range retiredLabels {
		if strings.Contains(v, "'"+l+"'") || strings.Contains(v, `"`+l+`"`) || (len(fields) > 0 && fields[0] == l) {
			return l, true
		}
	}
	return "", false
}

func TestRetiredRunsOnLabel(t *testing.T) {
	for _, c := range []struct {
		v       string
		retired bool
	}{
		{`${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'bigdisk' }}`, false},
		{`${{ github.server_url == 'https://github.com' && 'bigdisk' || 'ubuntu-latest' }}`, true},
		{`bigdisk`, true},
		{`bigdisk-docker`, true},
		{`${{ github.event_name == 'push' && fromJSON('["self-hosted","linux","x64","bigdisk-docker"]') || 'ubuntu-latest' }}`, true},
		{`ubuntu-latest`, false},
	} {
		if _, got := retiredRunsOnLabel(c.v); got != c.retired {
			t.Errorf("retiredRunsOnLabel(%q) = %v, want %v", c.v, got, c.retired)
		}
	}
}

// TestNoLabelTrigger: ci.yml neither fires on nor branches on `labeled`, which would cancel runs and overwrite CI Gate.
func TestNoLabelTrigger(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	m := prTypes.FindStringSubmatch(ci)
	if m == nil {
		t.Fatal("ci.yml's pull_request trigger lists no types")
	}
	if m[1] != "opened, synchronize, reopened, ready_for_review" {
		t.Errorf("ci.yml's pull_request types are [%s], want [opened, synchronize, reopened, ready_for_review]", m[1])
	}
	for _, bad := range []string{"github.event.action", "github.event.label.name"} {
		if strings.Contains(ci, bad) {
			t.Errorf("ci.yml tests %s; the gate must never be skipped by an event condition", bad)
		}
	}
}

// TestReadyForReviewTriggers: marking a draft ready starts both CI and the
// code review. CI Gate fails on a draft, so without `ready_for_review` a PR
// marked ready keeps the draft's failed gate and gets no review until its
// next push.
func TestReadyForReviewTriggers(t *testing.T) {
	cr, ok := readUnlessStripped(t, ".github/workflows/code-review.yml")
	if !ok {
		return
	}
	m := regexp.MustCompile(`(?m)^  pull_request_target:\n    types: \[(.*)\]$`).FindStringSubmatch(cr)
	if m == nil {
		t.Fatal("code-review.yml's pull_request_target trigger lists no types")
	}
	if !strings.Contains(", "+m[1]+",", " ready_for_review,") {
		t.Errorf("code-review.yml's pull_request_target types are [%s], want ready_for_review among them", m[1])
	}
}

// readUnlessStripped reads a repository file the published tree may not
// carry. It reports false only when the file is absent and a rule of
// labstrings.DefaultStripAtPublish names it: the exported tree drops it, so
// there is nothing to check. A file absent that no strip rule names, or any
// other read error, fails the test.
func readUnlessStripped(t *testing.T, rel string) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), rel)) // #nosec G304 -- a fixed path in this repository
	if err == nil {
		return string(b), true
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("reading %s: %v", rel, err)
	}
	stripped, matchErr := strippedAtPublish(rel)
	if matchErr != nil {
		t.Fatalf("matching %s against the strip-at-publish rules: %v", rel, matchErr)
	}
	if !stripped {
		t.Fatalf("reading %s: %v (no strip-at-publish rule names it, so every tree must carry it)", rel, err)
	}
	return "", false
}

// scansWorkflow reads scans.yml, the internal scans workflow that the
// published tree does not carry (stripped at publish): there, with nothing
// to check, it skips the rest of the test.
func scansWorkflow(t *testing.T) string {
	t.Helper()
	s, ok := readUnlessStripped(t, ".github/workflows/scans.yml")
	if !ok {
		t.Skip("scans.yml is stripped at publish")
	}
	return s
}

// strippedAtPublish reports whether a rule of labstrings.DefaultStripAtPublish
// names the slash-separated repository path rel.
func strippedAtPublish(rel string) (bool, error) {
	for _, rule := range labstrings.DefaultStripAtPublish {
		ok, err := labstrings.MatchPath(rule.Path, rel)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// TestStrippedAtPublish pins the rule readUnlessStripped relies on: the
// internal review workflow is stripped at publish, the public workflows are
// not, so an absent public workflow still fails.
func TestStrippedAtPublish(t *testing.T) {
	for _, name := range []string{"code-review.yml", "codeql.yml"} {
		if ok, err := strippedAtPublish(".github/workflows/" + name); err != nil || !ok {
			t.Errorf("strippedAtPublish(%s) = %v, %v; want true, nil", name, ok, err)
		}
	}
	for _, name := range labstrings.PublishedWorkflows {
		if ok, err := strippedAtPublish(".github/workflows/" + name); err != nil || ok {
			t.Errorf("strippedAtPublish(%s) = %v, %v; want false, nil", name, ok, err)
		}
	}
}

// fullTierIf is ci.yml's CI_FULL_TIER, read by CI Gate's FULL_TIER; nightlyIf is CI Gate's NIGHTLY (schedule and dispatch).
const (
	fullTierIf = "${{ " + fullTierCond + " }}"
	nightlyIf  = "${{ github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' }}"
)

var (
	jobKey = regexp.MustCompile(`^  ([A-Za-z0-9_-]+):$`)
	// gateCheck matches a CI Gate check line; a trailing YAML comment after
	// the tag (ci-template v1.67's `# v1.67: the full tier`) is allowed.
	gateCheck = regexp.MustCompile(`(?m)^\s*check ([A-Za-z0-9_-]+)\s+"\$\{\{ needs\.([A-Za-z0-9_-]+)\.result \}\}" (\S+)(?:\s+#.*)?$`)
)

// jobIDs lists the keys under ci.yml's `jobs:`.
func jobIDs(t *testing.T, workflow string) []string {
	t.Helper()
	var ids []string
	in := false
	for _, l := range strings.Split(workflow, "\n") {
		if l == "jobs:" {
			in = true
			continue
		}
		if !in {
			continue
		}
		if l != "" && l[0] != ' ' && l[0] != '#' {
			break
		}
		if m := jobKey.FindStringSubmatch(l); m != nil {
			ids = append(ids, m[1])
		}
	}
	if len(ids) == 0 {
		t.Fatal("ci.yml has no jobs")
	}
	return ids
}

// TestCIGateTiersMatchTheJobs: CI Gate needs every job, and each check line's tag is derived from the job's `if:`.
func TestCIGateTiersMatchTheJobs(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	gate := job(t, ci, "ci-gate")
	if got := jobIfOf(t, gate); got != gateIf {
		t.Errorf("CI Gate has if %q, want %q", got, gateIf)
	}
	if m := fullTierEn.FindStringSubmatch(gate); m == nil || m[1] != "env.CI_FULL_TIER" {
		t.Error("CI Gate's FULL_TIER is not ${{ env.CI_FULL_TIER }}")
	}
	if m := regexp.MustCompile(`(?m)^  CI_FULL_TIER: (.*)$`).FindStringSubmatch(ci); m == nil || m[1] != fullTierIf {
		t.Errorf("ci.yml's CI_FULL_TIER is not the full-tier condition %q", fullTierIf)
	}
	if m := regexp.MustCompile(`(?m)^          NIGHTLY: (.*)$`).FindStringSubmatch(gate); m == nil || m[1] != nightlyIf {
		t.Errorf("CI Gate's NIGHTLY is not the nightly condition %q", nightlyIf)
	}

	checks := map[string][]string{}
	for _, m := range gateCheck.FindAllStringSubmatch(gate, -1) {
		if m[1] != m[2] {
			t.Errorf("check line for %s reads needs.%s", m[1], m[2])
		}
		checks[m[1]] = append(checks[m[1]], m[3])
	}
	gateNeeds := needs(t, gate)

	var pr, pull, code, scoped, full, nightly, diff, once, proven []string
	for _, id := range jobIDs(t, ci) {
		text := job(t, ci, id)
		if id == "ci-gate" || outsideGate[id] {
			continue
		}
		if mainOnly[id] {
			if got := jobIfOf(t, text); got != publishIntegrationImageIf {
				t.Errorf("job %s has if %q, want %q", id, got, publishIntegrationImageIf)
			}
			if contains(gateNeeds, id) || len(checks[id]) != 0 {
				t.Errorf("CI Gate needs or checks %s, which runs on main only", id)
			}
			continue
		}
		if m := jobName.FindStringSubmatch(text); m != nil && (m[1] == "CI Gate" || m[1] == "Full Gate") {
			t.Errorf("job %s is named %q; CI Gate is the only gate", id, m[1])
		}
		want := "pr"
		raw := jobIfOf(t, text)
		if strings.Contains(raw, "mq_skip") {
			// v1.80: the merge queue proof term, once and with the job's own
			// id; v1.85.0: integration-image's names integration too.
			switch {
			case id == "integration-image":
				if strings.Count(raw, "mq_skip") != 2 || !strings.Contains(raw, integrationImageMQSkip) {
					t.Errorf("job %s reads mq_skip other than by %q", id, integrationImageMQSkip)
				}
			case strings.Count(raw, "mq_skip") != 1 || !strings.Contains(raw, mqSkipTerm(id)):
				t.Errorf("job %s reads mq_skip other than by %q", id, mqSkipTerm(id))
			}
			proven = append(proven, id)
		}
		// v1.85.0: the handover terms of a job that needs toolchain.
		cond := tierCondOf(t, id, text)
		switch cond {
		case toolchainJobIf:
			want = "once"
			once = append(once, id)
		case integrationImageJobIf:
			want = "code"
			code = append(code, id)
		case fullJobIf, integrationJobIf:
			want = "full"
			full = append(full, id)
		case nightlyJobIf:
			want = "nightly"
			nightly = append(nightly, id)
		case codeJobIf, goCodeJobIf:
			want = "code"
			code = append(code, id)
		case scopedJobIf:
			want = "scoped"
			scoped = append(scoped, id)
		case pullJobIf:
			want = "pull"
			pull = append(pull, id)
		case diffJobIf:
			want = "diff"
			diff = append(diff, id)
		case preflightIf, prJobIf:
			pr = append(pr, id)
		default:
			t.Errorf("job %s has if %q; a job carries the PR-tier, pull, code, scoped, full-tier or nightly condition", id, cond)
		}
		if !contains(gateNeeds, id) {
			t.Errorf("CI Gate does not need %s", id)
		}
		switch tags := checks[id]; {
		case len(tags) != 1:
			t.Errorf("CI Gate has %d check lines for %s, want 1", len(tags), id)
		case tags[0] != want:
			t.Errorf("CI Gate tags %s %q, want %q", id, tags[0], want)
		}
		delete(checks, id)
	}
	for id := range checks {
		t.Errorf("CI Gate checks %s, which is not a job", id)
	}
	if len(gateNeeds) != len(jobIDs(t, ci))-1-len(outsideGate)-len(mainOnly) {
		t.Errorf("CI Gate needs %v, want every other job exactly once", gateNeeds)
	}
	if !sameSet(pr, prTier) {
		t.Errorf("the PR tier is %v, want %v", pr, prTier)
	}
	if !sameSet(pull, pullTier) {
		t.Errorf("the pull-request-only tier is %v, want %v", pull, pullTier)
	}
	if m := regexp.MustCompile(`(?m)^          PULL: (.*)$`).FindStringSubmatch(gate); m == nil || m[1] != "${{ github.event_name == 'pull_request' }}" {
		t.Error("CI Gate's PULL is not ${{ github.event_name == 'pull_request' }}: a pull job's skip would pass on a pull request")
	}
	if !sameSet(code, codeTier) {
		t.Errorf("the code tier is %v, want %v", code, codeTier)
	}
	if !sameSet(scoped, scopedTier) {
		t.Errorf("the scoped tier is %v, want %v", scoped, scopedTier)
	}
	if !sameSet(full, fullTier) {
		t.Errorf("the full tier is %v, want %v", full, fullTier)
	}
	if !sameSet(nightly, nightlyTier) {
		t.Errorf("the nightly tier is %v, want %v", nightly, nightlyTier)
	}
	if !sameSet(once, onceTier) {
		t.Errorf("the once tier is %v, want %v", once, onceTier)
	}
	if !sameSet(diff, diffTier) {
		t.Errorf("the diff tier is %v, want %v", diff, diffTier)
	}
	if m := regexp.MustCompile(`(?m)^          DIFF_EVENT: (.*)$`).FindStringSubmatch(gate); m == nil || m[1] != "${{ github.event_name == 'pull_request' || github.event_name == 'merge_group' }}" {
		t.Error("CI Gate's DIFF_EVENT is not pull_request or merge_group: a diff job's skip would pass where it must run")
	}
	if !sameSet(proven, mqProofJobs) {
		t.Errorf("the jobs a merge queue proof skips are %v, want %v", proven, mqProofJobs)
	}
	pre := job(t, ci, "preflight")
	// v1.86.0 adds MQ_SCOPE_JOBS in the same <id>=<prefix> form: count in MQ_PROOF_JOBS only.
	proofBlock := regexp.MustCompile(`(?m)^          MQ_PROOF_JOBS: \|\n((?:            .*\n)+)`).FindStringSubmatch(pre)
	if proofBlock == nil {
		t.Fatal("preflight sets no MQ_PROOF_JOBS block")
	}
	for _, id := range mqProofJobs {
		if n := len(regexp.MustCompile(`(?m)^            `+regexp.QuoteMeta(id)+`=\S`).FindAllString(proofBlock[1], -1)); n != 1 {
			t.Errorf("preflight's MQ_PROOF_JOBS names %s %d times, want 1", id, n)
		}
	}
	for _, id := range []string{"test-race", "fips", "merge-check"} {
		if strings.Contains(pre, "            "+id+"=") {
			t.Errorf("MQ_PROOF_JOBS names %s, which the merge queue must always run", id)
		}
	}
	// A full-tier job may need a PR-tier job; never the other way round.
	for _, j := range append(append(append(append([]string{}, prTier...), pullTier...), codeTier...), scopedTier...) {
		for _, n := range needs(t, job(t, ci, j)) {
			if contains(fullTier, n) || contains(nightlyTier, n) {
				t.Errorf("PR-tier job %s needs full-tier job %s", j, n)
			}
		}
	}
	// The skip rule itself is exercised by running the script:
	// TestCIGateScriptDecides.
}

// TestUnitTiers: the image job's unit run is uninstrumented and keeps every
// gate that rode on it; the -race run with its budget is Race's, which v1.23
// puts on the PR tier.
func TestUnitTiers(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	// PR-tier unit legs, coverage and adjacent checks run through ci-toolchain-run; the releasability gate is in the lint job.
	image := job(t, ci, "image")
	// The unit tier runs once, under -race, in Race: the image job runs no unit leg.
	if strings.Contains(image, "test-unit") || strings.Contains(image, "coverage-gate") {
		t.Error("the image job still runs a unit leg or the coverage gate; both run once, in Race")
	}
	for _, want := range []string{
		`make ci-toolchain-run CMD="make test-calibration"`,
		`make ci-toolchain-run CMD="make api-diff"`,
	} {
		if !strings.Contains(image, want) {
			t.Errorf("the image job lacks %q", want)
		}
	}
	if want := `make ci-toolchain-run CMD="make releasability"`; !strings.Contains(job(t, ci, "lint"), want) {
		t.Errorf("the lint job lacks %q", want)
	}
	race := job(t, ci, "test-race")
	if !strings.Contains(race, `run: make ci-toolchain-run CMD="make test-unit-shard RACE_SHARD=${{ matrix.shard }} UNIT_TEST_FLAGS=-v" CI_OUT=coverage.out`+"\n") {
		t.Error("Race does not run make test-unit-shard (test-unit and the coverage gate over its shard) in the toolchain image")
	}
	mk := readFile(t, "Makefile")
	for _, want := range []string{
		"UNIT_TEST_RACE ?= -race",
		"test-unit UNIT_TEST_RACE=\n",
		"UNIT_TEST_TARGET ?= 240",
	} {
		if !strings.Contains(mk, want) {
			t.Errorf("Makefile lacks %q", want)
		}
	}
}

// TestFIPSGateIsStrictAndInCI: FIPS moved from nightly.yml into the full tier
// without losing its strict mode or either of its test steps.
func TestFIPSGateIsStrictAndInCI(t *testing.T) {
	fips := job(t, readFile(t, ".github/workflows/ci.yml"), "fips")
	for _, want := range []string{
		"name: FIPS\n",
		`run: make ci-toolchain-run CMD="make ` + fipsModeTarget + `"` + "\n",
	} {
		if !strings.Contains(fips, want) {
			t.Errorf("the FIPS job lacks %q", want)
		}
	}
	// The gate's mode, packages and timeouts live in the target the job runs
	// in the toolchain image, in this order: a failure stops the ones after.
	mk := readFile(t, "Makefile")
	at := strings.Index(mk, "\n"+fipsModeTarget+":")
	if at < 0 {
		t.Fatalf("the Makefile has no %s target", fipsModeTarget)
	}
	recipe := mk[at:]
	if end := strings.Index(recipe[1:], "\n\n"); end >= 0 {
		recipe = recipe[:end+1]
	}
	// The pinned certified module first, then the toolchain's own: both, always.
	if want := "\nFIPS_MODULES := v1.26.0 latest\n"; !strings.Contains(mk, want) {
		t.Errorf("the Makefile lacks %q", strings.TrimSpace(want))
	}
	last := -1
	for _, want := range []string{
		fipsModeTarget + ": export GODEBUG := fips140=only",
		"set -eu; for module in $(FIPS_MODULES); do ",
		`export GOFIPS140="$$module"; `,
		"go build ./...; ",
		"go test -count=1 -timeout=900s -v -run '^TestFIPSImportOf(ACryptsetupArgon2idVolume|ACryptsetupVolumeWithShortSalts|ACryptsetupVolumeWithAnUnboundKey|SHA1AFVolumes)$$' ./pkg/luks2; ",
		"go test -count=1 -timeout=900s ./...; ",
	} {
		i := strings.Index(recipe, want)
		if i < 0 {
			t.Errorf("%s lacks %q", fipsModeTarget, want)
			continue
		}
		if i < last {
			t.Errorf("%s runs %q out of order", fipsModeTarget, want)
		}
		last = i
	}
	if !regexp.MustCompile(`(?m)^\.PHONY:.* ` + regexp.QuoteMeta(fipsModeTarget) + `( |$)`).MatchString(mk) {
		t.Errorf("%s is not .PHONY", fipsModeTarget)
	}
	if strings.Contains(readFile(t, ".github/workflows/nightly.yml"), "fips140") {
		t.Error("nightly.yml still carries a FIPS job; it runs in ci.yml's full tier")
	}
}

// TestImageUnpacksEveryPinnedFIPSModule: the gate's image user cannot write the module cache, so the image build unpacks each pinned version of FIPS_MODULES before the chmod that lets that user read it.
func TestImageUnpacksEveryPinnedFIPSModule(t *testing.T) {
	modules := regexp.MustCompile(`(?m)^FIPS_MODULES := (.+)$`).FindStringSubmatch(readFile(t, "Makefile"))
	if modules == nil {
		t.Fatal("the Makefile has no FIPS_MODULES")
	}
	_, step, ok := strings.Cut(readFile(t, "build/docker/devcontainer/Dockerfile"), "\n    go mod download; \\\n")
	if ok {
		step, _, ok = strings.Cut(step, `    chmod -R a+rX "$(go env GOMODCACHE)"`+"\n")
	}
	if !ok {
		t.Fatal("the devcontainer Dockerfile has no go mod download step that ends in the module cache's chmod")
	}
	pinned := 0
	for _, module := range strings.Fields(modules[1]) {
		if module == "latest" {
			continue // the toolchain's own source: nothing to unpack
		}
		pinned++
		if want := "    GOFIPS140=" + module + " go list crypto/sha256; \\\n"; !strings.Contains(step, want) {
			t.Errorf("the devcontainer Dockerfile does not unpack %s of FIPS_MODULES: its go mod download step lacks %q", module, strings.TrimSpace(want))
		}
	}
	if pinned == 0 {
		t.Error("FIPS_MODULES pins no version; this check has gone dark")
	}
}

// fipsModeTarget is the Makefile target the FIPS job runs.
const fipsModeTarget = "test-fips-mode"

// The FIPS-mode target must not be a name a per-package pattern rule answers
// to: an explicit `test-fips` shadowed `test-%` for ./internal/fips, so
// `make test-fips` ran the whole module in FIPS mode instead of that package.
func TestFIPSModeTargetShadowsNoPerPackageTarget(t *testing.T) {
	mk := readFile(t, "Makefile")
	m := regexp.MustCompile(`(?m)^([^\s:#]+): export GODEBUG := fips140=only$`).FindStringSubmatch(mk)
	if m == nil {
		t.Fatal("the Makefile has no target that exports GODEBUG=fips140=only")
	}
	target := m[1]
	if target != fipsModeTarget {
		t.Errorf("the Makefile's FIPS-mode target is %s, want %s", target, fipsModeTarget)
	}
	var pkgs []string
	for _, m := range regexp.MustCompile(`(?m)^PKG_([A-Za-z0-9_]+)\s*:=`).FindAllStringSubmatch(mk, -1) {
		pkgs = append(pkgs, m[1])
	}
	if !contains(pkgs, "fips") {
		t.Fatal("the Makefile has no PKG_fips; this check has gone dark")
	}
	patterns := regexp.MustCompile(`(?m)^([A-Za-z0-9_.-]*)%:`).FindAllStringSubmatch(mk, -1)
	if len(patterns) == 0 {
		t.Fatal("the Makefile has no pattern rule; this check has gone dark")
	}
	for _, p := range patterns {
		for _, pkg := range pkgs {
			if target == p[1]+pkg {
				t.Errorf("%s is the per-package target %s%% for PKG_%s, which it shadows", target, p[1], pkg)
			}
		}
	}
}
