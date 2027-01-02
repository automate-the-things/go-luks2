package workflows

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// runnerLabelsStep is the preflight step that checks every workflow's
// runs-on; runnerLabelsSelfTest runs its Python on the fixtures first.
const (
	runnerLabelsStep     = "Runner labels (ruling 633)"
	runnerLabelsSelfTest = "Runner labels self-test"
	runnerLabelsDir      = "test/ci/workflows/testdata/runnerlabels"
	runnerLabelsScript   = ".github/scripts/runner_labels.py"
)

// preflightRunsOn is ci-template v1.52's preflight runs-on: the bigdisk pool
// on github.com, the repository variable CI_PREFLIGHT_RUNS_ON (runs-on JSON)
// its override, and ubuntu-latest off github.com.
const preflightRunsOn = `${{ github.server_url == 'https://github.com' && ((github.event_name == 'push' && github.ref == 'refs/heads/main') || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository)) && fromJSON(vars.CI_PREFLIGHT_RUNS_ON || '["self-hosted","linux","x64","bigdisk"]') || 'ubuntu-latest' }}`

// preflightRunsOnV165Expr is ci-template v1.65's preflight runs-on value:
// under the repository variable CI_RUNNER_POOL=balanced, v1.63's form (the
// main-only label on a push to main when CI_MAIN_RUNNER_LABEL and
// CI_MAIN_RUNNER_LABEL_DOCKER are set, otherwise CI_PREFLIGHT_RUNS_ON, read
// again, or bigdisk for a push to main and a same-repository pull request,
// ubuntu-latest for every other event); without it ubuntu-latest on every
// event, as v1.64's literal was.
const preflightRunsOnV165Expr = `${{ vars.CI_RUNNER_POOL == 'balanced' && (github.server_url == 'https://github.com' && github.event_name == 'push' && github.ref == 'refs/heads/main' && vars.CI_MAIN_RUNNER_LABEL && vars.CI_MAIN_RUNNER_LABEL_DOCKER && fromJSON(format('["self-hosted","linux","x64","{0}"]', vars.CI_MAIN_RUNNER_LABEL)) || github.server_url == 'https://github.com' && ((github.event_name == 'push' && github.ref == 'refs/heads/main') || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository)) && fromJSON(vars.CI_PREFLIGHT_RUNS_ON || '["self-hosted","linux","x64","bigdisk"]') || 'ubuntu-latest') || 'ubuntu-latest' }}`

// preflightRunsOnV165 is ci-template v1.65's preflight runs-on value with its
// comment. v1.65 replaced v1.64's literal (`ubuntu-latest   # v1.64`, which
// the runner-label checker still accepts on preflight).
const preflightRunsOnV165 = preflightRunsOnV165Expr + "   # v1.65"

// preflightRunsOnV166Expr is ci-template v1.66's preflight runs-on value:
// under CI_RUNNER_POOL=balanced, a push to main with both main-only labels
// set takes ubuntu-latest (the label's value is never read), and a
// merge_group run is placed like a same-repository pull request.
const preflightRunsOnV166Expr = `${{ vars.CI_RUNNER_POOL == 'balanced' && (github.server_url == 'https://github.com' && github.event_name == 'push' && github.ref == 'refs/heads/main' && vars.CI_MAIN_RUNNER_LABEL && vars.CI_MAIN_RUNNER_LABEL_DOCKER && 'ubuntu-latest' || github.server_url == 'https://github.com' && ((github.event_name == 'push' && github.ref == 'refs/heads/main') || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository) || github.event_name == 'merge_group') && fromJSON(vars.CI_PREFLIGHT_RUNS_ON || '["self-hosted","linux","x64","bigdisk"]') || 'ubuntu-latest') || 'ubuntu-latest' }}`

// preflightRunsOnV166 is ci-template v1.66's preflight runs-on value with its
// comment, the form ci.yml's preflight holds.
const preflightRunsOnV166 = preflightRunsOnV166Expr + "   # v1.66"

// preflightRunsOnV176 is ci-template v1.76's preflight runs-on value with its
// trailing comment: ubuntu-latest on every event (v1.76 (b)).
const preflightRunsOnV176 = "ubuntu-latest   # v1.76"

// templateHarnessRunsOnV178 is ci-template v1.78's template-harness runs-on
// value with its trailing comment: ubuntu-latest (python3) on github.com on
// every event, `batch` only off github.com.
const templateHarnessRunsOnV178 = "${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'batch' }}   # v1.78: hosted on every event, python3 on the runner"

// gitleaksRunsOnV180 is ci-template v1.80's gitleaks runs-on value with its
// trailing comment: hosted as template-harness, `batch` only off github.com.
const gitleaksRunsOnV180 = "${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'batch' }}   # v1.80: hosted, as template-harness"

// releaseRunsOn is the runs-on line of the release-runner `if:` fixtures.
const releaseRunsOn = "release  # self-hosted: hardware: the host"

// labelsCase is one manifest.txt line: the expected result, the workflow
// file name the fixture is copied to, the fixture and the output texts.
type labelsCase struct {
	result, file, fixture string
	texts                 []string
}

func labelsManifest(t *testing.T) []labelsCase {
	t.Helper()
	var cases []labelsCase
	for i, l := range strings.Split(readFile(t, runnerLabelsDir+"/manifest.txt"), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "|")
		if len(f) < 4 {
			t.Fatalf("manifest.txt line %d has %d fields, want result|file|fixture|text...: %q", i+1, len(f), l)
		}
		cases = append(cases, labelsCase{f[0], f[1], f[2], f[3:]})
	}
	return cases
}

// stepBody returns the text of a preflight step, from its `- name:` line to
// the next step.
func stepBody(t *testing.T, name string) string {
	t.Helper()
	pre := job(t, readFile(t, ".github/workflows/ci.yml"), "preflight")
	_, rest, ok := strings.Cut(pre, "      - name: "+name+"\n")
	if !ok {
		t.Fatalf("preflight has no %q step", name)
	}
	if i := strings.Index(rest, "\n      - "); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

// TestRunnerLabelsManifest: every case names a fixture that exists, whose
// name states its result; every fixture is listed; every runner-label form
// the step must reject or accept has its case.
func TestRunnerLabelsManifest(t *testing.T) {
	cases := labelsManifest(t)
	byFixture := map[string]labelsCase{}
	for _, c := range cases {
		if c.result != "accept" && c.result != "reject" {
			t.Errorf("%s: result %q, want accept or reject", c.fixture, c.result)
		}
		if !strings.HasPrefix(c.fixture, c.result+"-") {
			t.Errorf("%s: its name does not start with its result %q", c.fixture, c.result+"-")
		}
		// Any case of .yml or .yaml, dotfiles too; another name only for a
		// reject-workflow- case (the check refuses any other file there), or
		// the accept-workflow- case of the code-review template's changelog,
		// the one other file the check accepts there.
		ext := strings.ToLower(filepath.Ext(c.file))
		otherFile := strings.HasPrefix(c.fixture, "reject-workflow-") ||
			(strings.HasPrefix(c.fixture, "accept-workflow-") && c.file == "CHANGELOG-code-review.md")
		if c.file != filepath.Base(c.file) || (ext != ".yml" && ext != ".yaml" && !otherFile) {
			t.Errorf("%s: workflow file %q is not a bare .yml or .yaml name", c.fixture, c.file)
		}
		if _, dup := byFixture[c.fixture]; dup {
			t.Errorf("%s is listed twice", c.fixture)
		}
		byFixture[c.fixture] = c
		want := "OK:"
		if c.result == "reject" {
			want = c.file + ":"
		}
		if !strings.HasPrefix(c.texts[0], want) {
			t.Errorf("%s: first text %q, want one starting %q", c.fixture, c.texts[0], want)
		}
	}
	entries, err := os.ReadDir(filepath.Join(repoRoot(t), runnerLabelsDir))
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, e := range entries {
		if e.Name() != "manifest.txt" {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	for _, f := range files {
		if _, ok := byFixture[f]; !ok {
			t.Errorf("%s/%s is in no manifest case", runnerLabelsDir, f)
		}
	}
	for f := range byFixture {
		if _, err := os.Stat(filepath.Join(repoRoot(t), runnerLabelsDir, f)); err != nil {
			t.Errorf("manifest case %s: %v", f, err)
		}
	}

	// fixture -> (workflow file, runs-on the fixture's one job carries).
	for _, w := range []struct{ fixture, file, job, runsOn string }{
		{"reject-vars-fallback.yml", "", "lint", "${{ vars.RUNNER || 'ubuntu-latest' }}"},
		{"reject-needs-fallback.yml", "", "lint", "${{ needs.setup.outputs.runner || 'ubuntu-latest' }}"},
		{"reject-inputs-fallback.yml", "", "lint", "${{ inputs.runner || 'ubuntu-latest' }}"},
		{"reject-release-by-value.yml", "", "lint", "${{ format('{0}{1}', 'rel', 'ease') }}  # self-hosted: hardware: the host"},
		{"reject-release-by-name.yml", "", "lint", "release  # self-hosted: hardware: the host"},
		{"accept-literal.yml", "", "lint", "ubuntu-latest"},
		// A release job's `if:` passes only in the allow-listed form: its
		// top-level && terms name a push and a tag ref; nothing is sampled.
		{"reject-release-pr-head-format.yml", "", "lint", releaseRunsOn},
		{"reject-release-push-ref-format.yml", "", "lint", releaseRunsOn},
		{"reject-release-push-ref-name-format.yml", "", "lint", releaseRunsOn},
		{"reject-release-top-level-or.yml", "", "lint", releaseRunsOn},
		{"reject-release-top-level-not.yml", "", "lint", releaseRunsOn},
		{"accept-release-tag-narrowed.yml", "", "lint", releaseRunsOn},
		{"reject-release-pr-head-ref.yml", "", "lint", releaseRunsOn},
		{"reject-release-pr-head-prefix.yml", "", "lint", releaseRunsOn},
		{"reject-release-prt-base-ref.yml", "", "lint", releaseRunsOn},
		{"reject-release-push-branch.yml", "", "lint", releaseRunsOn},
		{"reject-release-push-ref-name.yml", "", "lint", releaseRunsOn},
		{"reject-release-dispatch-branch.yml", "", "lint", releaseRunsOn},
		{"reject-release-other-tag.yml", "", "lint", releaseRunsOn},
		// GitHub compares strings case-insensitively; a schedule's default branch can have any name.
		{"reject-release-push-main-case.yml", "", "lint", releaseRunsOn},
		{"reject-release-dispatch-main-case.yml", "", "lint", releaseRunsOn},
		{"reject-release-pr-head-ref-case.yml", "", "lint", releaseRunsOn},
		{"reject-release-schedule-other-default.yml", "", "lint", releaseRunsOn},
		{"accept-release-push-tag.yml", "", "lint", releaseRunsOn},
		// Resume 15: a runs-on expression the repository does not use (RO_ALLOW)
		// counts as reaching `release`; nothing is sampled from its literals.
		{"reject-hosted-ref-self-hosted.yml", "", "lint", "${{ github.ref == 'refs/heads/topic' && 'self-hosted' || 'ubuntu-latest' }}"},
		{"reject-hosted-head-ref-case.yml", "", "lint", "${{ github.head_ref == 'Topic' && 'self-hosted' || 'ubuntu-latest' }}"},
		{"reject-release-pr-head-ref-index.yml", "", "lint", "${{ startsWith(github['head_ref'], 'rel') && github['head_ref'] || 'ubuntu-latest' }}"},
		{"reject-release-pr-head-ref-equals-format.yml", "", "lint", "${{ github.head_ref == format('{0}{1}', 'rele', 'ase') && github.head_ref || 'ubuntu-latest' }}"},
		{"reject-release-pr-head-ref-index-format.yml", "", "lint", "${{ github['head_ref'] == format('{0}{1}', 'rele', 'ase') && format('{0}{1}', 'rele', 'ase') || 'ubuntu-latest' }}"},
		{"reject-release-pr-head-ref-spaced.yml", "", "lint", "${{ startsWith(github . head_ref, 'rel') && github . head_ref || 'ubuntu-latest' }}"},
		{"reject-release-hidden-file.yml", ".hidden.yml", "lint", releaseRunsOn},
		{"reject-release-upper-extension.yml", "x.YML", "lint", releaseRunsOn},
		{"reject-workflow-other-file.yml", "notes.txt", "lint", releaseRunsOn},
		// The same release job as the changelog: skipped, never read as a workflow.
		{"accept-workflow-code-review-changelog.yml", "CHANGELOG-code-review.md", "lint", releaseRunsOn},
		{"reject-release-hosted-ref-routing.yml", "", "lint", "${{ (github.ref == 'refs/heads/topic' || github.head_ref == 'topic') && 'ubuntu-22.04' || 'ubuntu-latest' }}"},
		{"accept-server-url-routing.yml", "", "lint", templateRoutingExpression},
		// ci-template v1.49 part F.
		{"accept-preflight.yml", "ci.yml", "preflight", preflightRunsOn},
		{"reject-preflight-form-other-job.yml", "ci.yml", "lint", preflightRunsOn},
		{"reject-preflight-outside-ci.yml", "batch.yml", "preflight", preflightRunsOn},
		{"reject-preflight-other-default.yml", "ci.yml", "preflight", strings.Replace(preflightRunsOn, `"bigdisk"]`, `"bigdisk-docker"]`, 1)},
		{"reject-preflight-self-hosted-on-push.yml", "ci.yml", "preflight",
			`${{ github.event_name == 'push' && fromJSON('["self-hosted","linux","x64","bigdisk"]') || fromJSON(vars.CI_PREFLIGHT_RUNS_ON || '"ubuntu-latest"') }}`},
		{"reject-preflight-without-fromjson.yml", "ci.yml", "preflight", "${{ vars.CI_PREFLIGHT_RUNS_ON || 'ubuntu-latest' }}"},
		{"reject-preflight-other-variable.yml", "ci.yml", "preflight", strings.Replace(preflightRunsOn, "CI_PREFLIGHT_RUNS_ON", "CI_PREFLIGHT_RUNS_ON_X", 1)},
		{"reject-preflight-off-github-label.yml", "ci.yml", "preflight", strings.Replace(preflightRunsOn, "|| 'ubuntu-latest' }}", "|| 'bigdisk' }}", 1)},
		// ci-template v1.65 part L; v1.66 replaced its accepted form.
		{"accept-preflight-v166-balanced.yml", "ci.yml", "preflight", preflightRunsOnV166},
		{"reject-preflight-v166-form-other-job.yml", "ci.yml", "lint", preflightRunsOnV166Expr},
		{"reject-preflight-v165-pool-unset.yml", "ci.yml", "preflight", strings.Replace(preflightRunsOnV165Expr, "vars.CI_RUNNER_POOL == 'balanced'", "vars.CI_RUNNER_POOL != 'balanced'", 1)},
		{"reject-preflight-v165-fork-pr.yml", "ci.yml", "preflight", strings.Replace(preflightRunsOnV165Expr,
			"(github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository)", "github.event_name == 'pull_request'", 1)},
		{"reject-preflight-v165-form-other-job.yml", "ci.yml", "lint", preflightRunsOnV165Expr},
		{"reject-preflight-v165-pool-without-variable.yml", "ci.yml", "preflight", strings.Replace(preflightRunsOnV165Expr, "vars.CI_PREFLIGHT_RUNS_ON || ", "", 1)},
	} {
		c, ok := byFixture[w.fixture]
		if !ok {
			t.Errorf("the manifest has no %s case", w.fixture)
			continue
		}
		if w.file != "" && c.file != w.file {
			t.Errorf("%s runs as %s, want %s", w.fixture, c.file, w.file)
		}
		body := readFile(t, runnerLabelsDir+"/"+w.fixture)
		if want := "jobs:\n  " + w.job + ":\n    runs-on: " + w.runsOn + "\n"; !strings.Contains(body, want) {
			t.Errorf("%s does not hold job %s with runs-on %s", w.fixture, w.job, w.runsOn)
		}
	}
}

// TestRunnerLabelsSelfTestStep: preflight runs the runner-labels Python on
// the manifest's fixtures before the check itself, cut from that step's
// heredoc, so the Python has one copy.
func TestRunnerLabelsSelfTestStep(t *testing.T) {
	pre := job(t, readFile(t, ".github/workflows/ci.yml"), "preflight")
	self := strings.Index(pre, "      - name: "+runnerLabelsSelfTest+"\n")
	check := strings.Index(pre, "      - name: "+runnerLabelsStep+"\n")
	if self < 0 || check < 0 || self > check {
		t.Fatalf("preflight's %q step (at %d) does not come before %q (at %d)", runnerLabelsSelfTest, self, runnerLabelsStep, check)
	}
	// The checker is a repository file, run as is.
	step := stepBody(t, runnerLabelsStep)
	if n := strings.Count(step, "\n          python3 -I "+runnerLabelsScript+"\n"); n != 1 {
		t.Errorf("%q runs `python3 -I %s` %d times, want 1", runnerLabelsStep, runnerLabelsScript, n)
	}
	if strings.Contains(step, "<<'PY'") {
		t.Errorf("%q still holds a heredoc; the checker is %s", runnerLabelsStep, runnerLabelsScript)
	}
	if src := readFile(t, runnerLabelsScript); !strings.Contains(src, "\nimport json, os, re, sys\n") || !strings.Contains(src, `WF = ".github/workflows"`) {
		t.Errorf("%s is not the runner-labels checker", runnerLabelsScript)
	}
	body := stepBody(t, runnerLabelsSelfTest)
	for _, want := range []string{
		"dir=" + runnerLabelsDir + "\n",
		`done < "$dir/manifest.txt"`,
		`py="$PWD/` + runnerLabelsScript + `"`,
		`python3 -I "$py"`,
		`cp "$dir/${f[2]}" "$t/.github/workflows/${f[1]}"`,
		"accept) want=0 ;; reject) want=1 ;;",
		`[ "$rc" -eq "$want" ]`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("%q lacks %q", runnerLabelsSelfTest, want)
		}
	}
	if strings.Contains(body, "glob.glob(") || strings.Contains(body, "<<'") {
		t.Errorf("%q holds a script of its own; it must run %s", runnerLabelsSelfTest, runnerLabelsScript)
	}
}

// TestPreflightRunsOnTemplateForm: ci-template v1.76's preflight runs-on,
// ubuntu-latest, exactly once and on preflight only (v1.76 (b) withdraws the
// CI_RUNNER_POOL and CI_PREFLIGHT_RUNS_ON selection from preflight's runs-on),
// CI_PREFLIGHT_RUNS_ON read nowhere, CI_RUNNER_POOL in no runs-on and in no
// other job, and the schedule guard's AGENT_TOKEN passed off github.com only.
func TestPreflightRunsOnTemplateForm(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	pre := job(t, ci, "preflight")
	line := "    runs-on: " + preflightRunsOnV176 + "\n"
	if n := strings.Count(ci, line); n != 1 {
		t.Errorf("ci.yml holds v1.76's preflight runs-on %d times, want 1", n)
	}
	if !strings.Contains(pre, line) {
		t.Error("ci.yml's preflight job does not run on v1.76's preflight runs-on")
	}
	// v1.76 reads CI_PREFLIGHT_RUNS_ON nowhere (a comment that names it reads nothing).
	var code strings.Builder
	for _, l := range strings.SplitAfter(ci, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			code.WriteString(l)
		}
	}
	if n := strings.Count(code.String(), "vars.CI_PREFLIGHT_RUNS_ON"); n != 0 {
		t.Errorf("ci.yml reads CI_PREFLIGHT_RUNS_ON %d times, want 0 (v1.76)", n)
	}
	// CI_RUNNER_POOL: no runs-on reads it, and nothing outside preflight
	// (its Balanced runner pool step reads it).
	for _, m := range jobRunsOn.FindAllStringSubmatch(ci, -1) {
		if strings.Contains(m[1], "vars.CI_RUNNER_POOL") {
			t.Errorf("a runs-on reads CI_RUNNER_POOL, which v1.76 withdraws: %.80s", m[1])
		}
	}
	if n, in := strings.Count(ci, "vars.CI_RUNNER_POOL"), strings.Count(pre, "vars.CI_RUNNER_POOL"); n != in {
		t.Errorf("ci.yml reads CI_RUNNER_POOL %d times outside the preflight job, want 0", n-in)
	}
	bot := "          BOT: ${{ github.server_url != 'https://github.com' && (github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main')) && secrets.AGENT_TOKEN || '' }}\n"
	if !strings.Contains(pre, bot) {
		t.Error("the schedule guard's BOT is not v1.49's off-github.com-only form")
	}
}

// balancedPoolStep is ci-template v1.64's runner selection step in preflight;
// its outputs `runner` and `runner_docker` are every other job's runs-on.
const balancedPoolStep = "Balanced runner pool (ruling 1137)"

// balancedPoolSHA256 is the SHA-256 of the v1.79 template's step body (the
// text after its `- name:` line up to the next step), byte for byte, v1.59's
// short listing included: a listing short of its total_count is a lower
// bound, named in SHORT with a notice, and the choice still uses it. v1.67
// adds the held run's `if:`; v1.68 makes CI_QUEUE_RUNNER_LABEL replace each
// self-hosted list on a merge_group run only (v1.69 to v1.78 leave the step
// as v1.68 has it); v1.79 adds the two-way overflow (OW, HW) ahead of every
// other choice; v1.80 to v1.81 leave the step as v1.79 has it; v1.82 appends
// the queue label beside the pool label instead (v1.83 leaves the step as
// v1.82 has it); v1.85.2 puts hosted first (ruling 1914) and drops the
// unreachable WAIT_LIMIT branch (v1.85.3 leaves the step as v1.85.2 has it;
// RUN_D is this repository's count); v1.86.0 keeps a run hosted on a hosted
// backlog and reads an unset CI_HOSTED_SHARE as 150; v1.86.1 (owner order
// 12-11, ruling 1959) makes CI_RUNNER_POOL hosted, self-hosted or balanced,
// fails preflight on any other value or an unset cap, and overflows a
// hosted backlog self-hosted. A change to the step is
// a template bump, made with this pin.
const balancedPoolSHA256 = "af4b4af2b2e83176b951fa6ad137750e486552732906acd54c5e465e68ff2411"

// runnerSelectTests is ci-template v1.80's testdata/runner-select-tests.py
// (byte for byte v1.79's) with the W1 clock-skew fix (W1 accepts
// `waited 12[0-9]s`, the same change as the template's),
// the template file verbatim (shipped with no #! line since v1.66); its parts
// cover the balance, the main-only runners, the public-repository wait
// overflow, the v1.66 merge_group placement, the v1.68 queue runner label
// (part Q), the v1.79 two-way overflow (part W; v1.86.0: a hosted backlog
// stays hosted; v1.86.1: it overflows self-hosted) and, since v1.85.2, hosted
// first (part A), v1.86.1's pool switch (parts T and V), v1.88.0's pull request
// label (part P) and v1.89.0's queue units first (part M). runnerSelectTestsSHA256
// pins the whole file. It reads the step out of the ci.yml in its parent
// directory and runs it against a fake Actions API.
const (
	runnerSelectTests       = "test/ci/workflows/testdata/runner-select-tests.py"
	runnerSelectTestsSHA256 = "8dba8940efff2554a7410504859f7019225eb59a2983110b80a63295cb869b21"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// TestBalancedRunnerPoolStepIsTheTemplates: preflight holds v1.64's
// `Balanced runner pool` step once, its body the template's byte for byte
// (v1.79, balancedPoolSHA256),
// and outputs what it picks as `runner` and `runner_docker`; v1.48's
// overflow step and its env limits are gone.
func TestBalancedRunnerPoolStepIsTheTemplates(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	if n := strings.Count(ci, "      - name: "+balancedPoolStep+"\n"); n != 1 {
		t.Fatalf("ci.yml holds the %q step %d times, want 1", balancedPoolStep, n)
	}
	body := stepBody(t, balancedPoolStep)
	if got := sha256Hex(body); got != balancedPoolSHA256 {
		t.Errorf("the %q step body drifted from ci-template v1.89.2: sha256 %s, want %s", balancedPoolStep, got, balancedPoolSHA256)
	}
	if !strings.HasPrefix(body, "        id: runner\n") {
		t.Errorf("the %q step's id is not `runner`", balancedPoolStep)
	}
	pre := job(t, ci, "preflight")
	for _, out := range []string{
		"      runner: ${{ steps.runner.outputs.runner }}\n",
		"      runner_docker: ${{ steps.runner.outputs.runner_docker }}\n",
	} {
		if !strings.Contains(pre, out) {
			t.Errorf("preflight does not output %q", strings.TrimSpace(out))
		}
	}
	for _, gone := range []string{"HOSTED_JOBS_PER_REPO:", "HOSTED_QUEUE_GRACE_SECONDS:", "      - name: Hosted or overflow runner"} {
		if strings.Contains(ci, gone) {
			t.Errorf("ci.yml still holds %q, which ci-template v1.54 removes", gone)
		}
	}
}

// TestRunnerSelectTestsPassOnTheStep runs the template test data against ci.yml's step; it skips without python3 and bash.
func TestRunnerSelectTestsPassOnTheStep(t *testing.T) {
	// The template ships the file with no #! line (since v1.66), so testdata holds
	// it verbatim and runnerSelectTestsSHA256 pins it.
	data := readFile(t, runnerSelectTests)
	if got := sha256Hex(data); got != runnerSelectTestsSHA256 {
		t.Fatalf("%s is not ci-template v1.89.2's runner-select-tests.py: sha256 %s, want %s", runnerSelectTests, got, runnerSelectTestsSHA256)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		// ci-template v1.78 (DS-11247): the template-harness job runs this
		// wrapper on a hosted runner with CI_REQUIRE_PYTHON3=1, where a
		// missing python3 fails instead of skipping.
		if os.Getenv("CI_REQUIRE_PYTHON3") == "1" {
			t.Fatalf("python3 not found and CI_REQUIRE_PYTHON3=1: %s must run (ci-template v1.78)", runnerSelectTests)
		}
		t.Skip("python3 is not installed; the step body is pinned by TestBalancedRunnerPoolStepIsTheTemplates")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed; the step body is pinned by TestBalancedRunnerPoolStepIsTheTemplates")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "testdata"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ci.yml"), []byte(readFile(t, ".github/workflows/ci.yml")), 0o644); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "testdata", "runner-select-tests.py")
	if err := os.WriteFile(script, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(python, "-I", script).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "ALL PASS") {
		t.Fatalf("runner-select-tests.py against ci.yml: %v\n%s", err, out)
	}
}

// templateHarnessTest is ci.yml's TEMPLATE_HARNESS_TEST (ci-template v1.78):
// this package and a -run pattern that selects every wrapper of a template
// testdata/*-tests.py script.
const templateHarnessTest = `  TEMPLATE_HARNESS_TEST: "./test/ci/workflows -run '^TestRunnerSelectTestsPassOnTheStep$'"` + "\n"

// TestTemplateHarnessRunsTheWrappers: ci.yml sets TEMPLATE_HARNESS_TEST once,
// to this package and a pattern matching TestRunnerSelectTestsPassOnTheStep,
// the one wrapper that runs a template script with python3; the
// template-harness job requires python3 and CI Gate checks it as `code`.
func TestTemplateHarnessRunsTheWrappers(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	if n := strings.Count(ci, templateHarnessTest); n != 1 {
		t.Errorf("ci.yml sets %q %d times, want 1", strings.TrimSpace(templateHarnessTest), n)
	}
	j := job(t, ci, "template-harness")
	for _, want := range []string{
		"      CI_REQUIRE_PYTHON3: '1'\n",
		"    if: ${{ needs.preflight.outputs.verdict == 'run' && needs.preflight.outputs.docs_only != 'true' && needs.preflight.outputs.code_paths != 'false' && !contains(needs.preflight.outputs.mq_skip, ',template-harness,') }}\n",
		`eval "go test -count=1 -v ${TEMPLATE_HARNESS_TEST}"`,
	} {
		if !strings.Contains(j, want) {
			t.Errorf("template-harness lacks %q", want)
		}
	}
	gate := job(t, ci, "ci-gate")
	if !strings.Contains(gate, `check template-harness "${{ needs.template-harness.result }}" code`) {
		t.Error("CI Gate does not check template-harness as code")
	}
}

// runnerSelectSelfTest is the preflight step that runs runnerSelectTests in
// CI, where the toolchain image that runs the Go tests has no python3.
const runnerSelectSelfTest = "Runner select self-test"

// TestRunnerSelectSelfTestStep: preflight, which CI Gate needs, runs the
// carried harness against ci.yml the way TestRunnerSelectTestsPassOnTheStep
// does, and fails on a failing case.
func TestRunnerSelectSelfTestStep(t *testing.T) {
	wf := readFile(t, ".github/workflows/ci.yml")
	pre := job(t, wf, "preflight")
	if !strings.Contains(pre, "      - name: "+runnerSelectSelfTest+"\n") {
		t.Fatalf("preflight has no %q step", runnerSelectSelfTest)
	}
	gate := job(t, wf, "ci-gate")
	needs := ""
	for _, line := range strings.Split(gate, "\n") {
		if strings.HasPrefix(line, "    needs: ") {
			needs = line
			break
		}
	}
	if !strings.Contains(needs, "[preflight,") && !strings.Contains(needs, "needs: preflight") {
		t.Errorf("ci-gate does not need preflight: %q", needs)
	}
	body := stepBody(t, runnerSelectSelfTest)
	for _, want := range []string{
		"set -euo pipefail\n",
		`mkdir -p "$t/testdata"`,
		`cp .github/workflows/ci.yml "$t/ci.yml"`,
		`cp ` + runnerSelectTests + ` "$t/testdata/runner-select-tests.py"`,
		`out=$(python3 -I "$t/testdata/runner-select-tests.py" 2>&1) || rc=$?`,
		`[ "$rc" -eq 0 ] || {`,
		`grep -q 'ALL PASS' <<<"$out" || {`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("%q lacks %q", runnerSelectSelfTest, want)
		}
	}
	if strings.Contains(body, "continue-on-error") || strings.Contains(body, "|| true") {
		t.Errorf("%q must fail the job on a failing case", runnerSelectSelfTest)
	}
	if strings.Contains(pre, "continue-on-error") {
		t.Errorf("preflight carries continue-on-error; a failing %q must fail it", runnerSelectSelfTest)
	}
}
