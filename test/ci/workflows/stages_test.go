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
)

// The CI standard: build, test, security and deps-check run in the toolchain
// image built at the commit under test, the integration suite in its
// integration image, and no stage runs on the runner itself. These pin the two
// jobs that do it to the make targets that carry the mechanism, so a step
// quietly moved back onto the runner fails here rather than in a review.

// stepRun maps each step name in a job to its `run:` text.
func stepRun(t *testing.T, jobText string) map[string]string {
	t.Helper()
	steps := map[string]string{}
	name := ""
	for _, block := range strings.Split(jobText, "\n      - ") {
		if m := regexp.MustCompile(`(?m)^name: (.+)$`).FindStringSubmatch(block); m != nil {
			name = m[1]
		} else {
			continue
		}
		if i := strings.Index(block, "run: "); i >= 0 {
			run := block[i+len("run: "):]
			// A one-line run ends at its newline; anything after it is the
			// next step's leading comment.
			if !strings.HasPrefix(run, "|") {
				run, _, _ = strings.Cut(run, "\n")
			}
			steps[name] = run
		}
	}
	return steps
}

func TestImageJobRunsEveryToolchainStageInTheImage(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	image := job(t, ci, "image")
	steps := stepRun(t, image)
	// The lint-class stages are the lint job's.
	lint := job(t, ci, "lint")
	lintSteps := stepRun(t, lint)

	for stage, where := range map[string]struct{ job, network string }{
		"make lint":  {"lint", ""},
		"make build": {"image", ""},
	} {
		// No "make test" stage: it re-ran the default-tag unit suite the
		// unit legs run (TestImageJobRunsNoSeparateMakeTest).
		network := where.network
		name := stage // the template's step name is the stage
		jobText, jobSteps := image, steps
		if where.job == "lint" {
			jobText, jobSteps = lint, lintSteps
		}
		run, ok := jobSteps[name]
		if !ok {
			t.Errorf("the %s job has no step %q", where.job, name)
			continue
		}
		// The stage, with nothing before it in CMD; make variables may follow.
		if want := regexp.MustCompile(`make ci-toolchain-run CMD="` + regexp.QuoteMeta(stage) + `[" ]`); !want.MatchString(run) {
			t.Errorf("step %q does not run %s", name, want)
		}
		block := jobText[strings.Index(jobText, "name: "+name):]
		block = block[:strings.Index(block, "run: ")]
		if got := strings.Contains(block, "IN_IMAGE_NETWORK: bridge"); got != (network == "bridge") {
			t.Errorf("step %q: network bridge = %v, want %v", name, got, network == "bridge")
		}
	}

	// Every step after the image build runs in the toolchain image and runs
	// after a failed one, so one run reports every stage (ci-template v1.21).
	// v1.24 may narrow a step further: off on a docs-only change, or on the
	// full tier only; never wider. The template may close the line with its
	// version marker (`# v1.78 (pilot)`, `# v1.84.0`, `# v1.85.0: <note>`).
	keepsRunning := regexp.MustCompile(`\n        if: \$\{\{ !cancelled\(\) && env\.TOOLCHAIN_IMAGE != ''( && [^\n]*)? \}\}(   # v1\.[0-9]+(\.[0-9]+)?( \(pilot\)|: [^\n]*)?)?\n`) //nolint:misspell // the Actions function's spelling, not prose
	for _, jobText := range []string{image, lint} {
		built := false
		for _, block := range strings.Split(jobText, "\n      - ")[1:] {
			name, _, _ := strings.Cut(strings.TrimPrefix(block, "name: "), "\n")
			switch {
			case name == "Build the devcontainer images", name == "Build the toolchain image":
				built = true
			case !built, name == "Tear down", strings.HasPrefix(name, "Upload "),
				// v1.85.0: the cache restore, and the bound and save that run
				// on main only once every stage passed.
				name == "Restore the hosted Go cache (v1.85.0)", name == "Bound the hosted Go cache (v1.85.0)",
				name == "Save the hosted Go cache (v1.85.0)",
				name == "Releasability (private patterns)": // needs only the checkout
			case !keepsRunning.MatchString("\n" + block): //nolint:misspell // the Actions function's spelling, not prose
				t.Errorf("step %q does not keep running after a failed step once the toolchain image exists", name)
			}
		}
	}

	// v1.85.0: the image job builds the toolchain image alone, and only when
	// the run handed it none; the integration-image job builds the other.
	build := steps["Build the toolchain image"]
	for _, want := range []string{
		`make docker-build-toolchain ${bp:+"$bp"} MODULE_ENV_FILE="$RUNNER_TEMP/gomodauth.env"`,
		`rm -f "$RUNNER_TEMP/gomodauth.env"`,
		`TOOLCHAIN_IMAGE=$(make -s toolchain-image)`,
	} {
		if !strings.Contains(build, want) {
			t.Errorf("the image build step lacks %q", want)
		}
	}
	// The trivy image scan is in scans.yml; the job still names and leases the image.
	if strings.Contains(image, "IT_IMAGE") || strings.Contains(image, "make docker-build ") {
		t.Error("the image job still names or builds the integration image; integration-image builds it once per run")
	}
}

// TestImageJobRunsNoSeparateMakeTest: the default-tag unit suite runs once,
// under -race, in the Race job, whose legs write coverage-unit; the image
// job runs no `make test` step and no unit leg of its own (the no-race leg
// is gone). Only the calibration tests stay there, without -race.
func TestImageJobRunsNoSeparateMakeTest(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	image := job(t, ci, "image")
	steps := stepRun(t, image)
	for _, name := range []string{"make test (toolchain image)", "Unit legs and coverage gate, no -race (toolchain image)", "Upload coverage"} {
		if _, ok := steps[name]; ok {
			t.Errorf("the image job still runs %q; the unit tier runs once, in Race", name)
		}
	}
	if strings.Contains(image, "test-unit-norace") || strings.Contains(image, "name: coverage-unit") {
		t.Error("the image job still runs the no-race unit legs or uploads coverage-unit")
	}
	if run := steps["PBKDF2 calibration tests, no -race (toolchain image)"]; !strings.Contains(run, `make ci-toolchain-run CMD="make test-calibration"`) {
		t.Error("the image job lost the no-race PBKDF2 calibration step (#52 is invisible under -race)")
	}
	race := job(t, ci, "test-race")
	if !strings.Contains(race, `CMD="make test-unit-shard RACE_SHARD=${{ matrix.shard }} UNIT_TEST_FLAGS=-v" CI_OUT=coverage.out`) {
		t.Error("Race does not run its shard's unit legs and coverage gate that write coverage-unit-<shard>")
	}
	if !strings.Contains(race, "          name: coverage-unit-${{ matrix.shard }}   # CUSTOMIZE (go-luks2, #613): one artifact per race shard\n          path: coverage.out\n") {
		t.Error("Race does not upload coverage.out as coverage-unit-<shard>")
	}
	// #613: three disjoint race shards; a failing shard never cancels the others.
	if !strings.Contains(race, "    strategy:\n      fail-fast: false\n      matrix:\n        shard: [1, 2, 3]\n") {
		t.Error("Race is not the three-shard matrix (fail-fast: false, shard: [1, 2, 3])")
	}
}

// TestCIGateIsHermetic: no ci.yml step runs a tree-independent check; scans.yml runs those, never on a PR or push. From v1.80 gosec and govulncheck run there too.
func TestCIGateIsHermetic(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	for _, advisory := range []string{"make deps-check", "make security", "trivy image"} {
		if strings.Contains(stripComments(ci), advisory) {
			t.Errorf("ci.yml runs %q; ci-template v1.42 runs it in scans.yml only", advisory)
		}
	}
	// v1.80: gosec and govulncheck leave the pull request; make security in
	// scans.yml (called by nightly.yml) runs both on main every night.
	lintRuns := stripComments(job(t, ci, "lint"))
	for _, scan := range []string{"make gosec", "make govulncheck", "govulncheck ./"} {
		if strings.Contains(lintRuns, scan) {
			t.Errorf("the lint job runs %q; ci-template v1.80 runs it nightly in scans.yml", scan)
		}
	}
	if !strings.Contains(readFile(t, "Makefile"), "security: gosec govulncheck") {
		t.Error("make security no longer runs gosec and govulncheck; v1.80 relies on it for the nightly scan")
	}
	scans := scansWorkflow(t)
	if regexp.MustCompile(`(?m)^  (pull_request|pull_request_target|push):`).MatchString(scans) {
		t.Error("scans.yml runs on a pull request or a push; its findings must never gate a change")
	}
	steps := job(t, scans, "scans")
	for name, cmd := range map[string]string{
		"make deps-check (toolchain image)": `make ci-toolchain-run CMD="make deps-check"`,
		"make security (toolchain image)":   `make ci-toolchain-run CMD="make security GO_BUILD_TAGS='$GO_BUILD_TAGS'"`,
	} {
		block := stepBlock(t, steps, name)
		if !strings.Contains(block, cmd) || !strings.Contains(block, "IN_IMAGE_NETWORK: bridge") {
			t.Errorf("scans.yml step %q does not run %s on the bridge network:\n%s", name, cmd, block)
		}
	}
}

// stepBlock is the text of the step named name in jobText, up to the next step.
func stepBlock(t *testing.T, jobText, name string) string {
	t.Helper()
	i := strings.Index(jobText, "\n      - name: "+name+"\n")
	if i < 0 {
		t.Fatalf("no step %q", name)
	}
	block := jobText[i+1:]
	if j := strings.Index(block[1:], "\n      - "); j >= 0 {
		block = block[:j+1]
	}
	return block
}

// runScript returns the `run: |` block scalar of one step block (as
// stepBlock returns it), dedented, so bash can run it as the runner would. It
// fails the test when the script still holds a `${{ … }}` expression: every
// value a script reads must come through env:.
func runScript(t *testing.T, step string) string {
	t.Helper()
	script := rawRunScript(t, step)
	if strings.Contains(script, "${{") {
		t.Fatalf("the step's script keeps an expression; pass it through env:\n%s", script)
	}
	return script
}

// rawRunScript is runScript with every `${{ … }}` expression left in place.
func rawRunScript(t *testing.T, step string) string {
	t.Helper()
	lines := strings.Split(step, "\n")
	start, indent := -1, 0
	for i, l := range lines {
		if strings.TrimSpace(l) == "run: |" {
			start, indent = i+1, len(l)-len(strings.TrimLeft(l, " "))
			break
		}
	}
	if start < 0 {
		t.Fatalf("the step has no `run: |` block:\n%s", step)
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
			t.Fatalf("run line %q is indented less than the first", l)
		}
		body = append(body, l[strip:])
	}
	script := strings.TrimSpace(strings.Join(body, "\n"))
	if script == "" {
		t.Fatal("the step's run block is empty")
	}
	return script + "\n"
}

// stripComments drops YAML comment lines, which may name a check that left.
func stripComments(s string) string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// TestApkIndexSumBeforeTheImageName: jobs naming the integration image first read APK_INDEX_SUM and APT_INDEX_SUM in the step before.
// lint-gates builds the toolchain image alone (ci-template v1.30, v1.77) and
// names no integration image.
func TestApkIndexSumBeforeTheImageName(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	for _, name := range []string{"integration-image", "integration", "soak"} {
		j := job(t, ci, name)
		var names []string
		for _, m := range regexp.MustCompile(`(?m)^      - name: (.+)$`).FindAllStringSubmatch(j, -1) {
			names = append(names, m[1])
		}
		at := -1
		for i, n := range names {
			if n == "Name the integration image" {
				at = i
			}
		}
		if at < 1 || names[at-1] != "Read the Alpine package index" {
			t.Errorf("%s does not read the Alpine package index right before naming the integration image: %v", name, names)
			continue
		}
		run := stepRun(t, j)["Read the Alpine package index"]
		wants := []string{"sum=$(make -s apk-index-sum)\n", `echo "APK_INDEX_SUM=$sum" >> "$GITHUB_ENV"`,
			`echo "apk_index_sum=$sum" >> "$GITHUB_OUTPUT"`,
			"sum=$(make -s apt-index-sum)\n", `echo "APT_INDEX_SUM=$sum" >> "$GITHUB_ENV"`,
			`echo "apt_index_sum=$sum" >> "$GITHUB_OUTPUT"`}
		if name != "integration-image" {
			// v1.85.0: the sums the integration-image job hashed into the
			// image's tag, so the job names the very image it handed over.
			block := stepBlock(t, j, "Read the Alpine package index")
			for _, want := range []string{
				"          SUM: ${{ needs.integration-image.outputs.apk_index_sum }}\n",
				"          APT_SUM: ${{ needs.integration-image.outputs.apt_index_sum }}\n",
			} {
				if !strings.Contains(block, want) {
					t.Errorf("%s's Read the Alpine package index step lacks %q", name, want)
				}
			}
			wants = []string{`echo "APK_INDEX_SUM=$SUM" >> "$GITHUB_ENV"`, `echo "APT_INDEX_SUM=$APT_SUM" >> "$GITHUB_ENV"`}
		}
		for _, want := range wants {
			if !strings.Contains(run, want) {
				t.Errorf("%s's Read the Alpine package index step lacks %q: %q", name, want, run)
			}
		}
	}
	// The public release ships no shell scripts (the releasability gate), so
	// the template's scripts/apk-index-sum.sh is the Makefile's apk-index-sum.
	if _, err := os.Stat(filepath.Join(repoRoot(t), "scripts")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the repository has a scripts/ directory (stat: %v); the public release ships no shell scripts", err)
	}
}

// itImageNamedAndLeased: ci-template v1.23 (ci-standard.md §9). A job takes
// the integration image's content-addressed name from `make -s it-image`,
// holds a lease on it, and its teardown removes the lease, never the image.
func itImageNamedAndLeased(t *testing.T, name, j string) {
	t.Helper()
	steps := stepRun(t, j)
	if got := strings.TrimSpace(steps["Name the integration image"]); got != `echo "IT_IMAGE=$(make -s it-image)" >> "$GITHUB_ENV"` {
		t.Errorf("%s does not name the integration image by make -s it-image: %q", name, got)
	}
	lease := steps["Lease the integration image"]
	for _, want := range []string{
		// The lease is bounded, taken by id with --pull never, and the tag is re-inspected for the same id.
		`lease="${CI_STACK_PREFIX}lease-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT-`,
		`docker create --pull never --name "$lease" "$id" true`,
		`[ "$(docker image inspect -f '{{.Id}}' "$IT_IMAGE" 2>/dev/null)" = "$id" ]`,
		`the integration image $IT_IMAGE is missing after one rebuild`,
		// The lease holds the id; later steps re-tag from it.
		`echo "IT_LEASE=$lease" >> "$GITHUB_ENV"`,
		`echo "IT_LEASE_ID=$id" >> "$GITHUB_ENV"`,
		// Inspect, lease and re-inspect run under the <prefix>image-lock container lock, bounded at 660 s, removing a lock older than 600 s.
		`image_lock() {`,
		`image_unlock() {`,
		`local lock="${CI_STACK_PREFIX}image-lock"`,
		`docker create --pull never --name "$lock" "$lock:base" true`,
		`i < 660`,
		`-ge 600 ]`,
		`declare -f image_lock image_unlock > "$RUNNER_TEMP/image-lock.sh"`,
	} {
		if !strings.Contains(lease, want) {
			t.Errorf("%s's lease step lacks %q", name, want)
		}
	}
	// The lock is taken before the first lease and dropped before the rebuild
	// (which runs without it), and taken again after it.
	if got := strings.Count(lease, "image_lock || exit 1"); got != 2 {
		t.Errorf("%s's lease step takes the image lock %d times, want 2 (before the lease and after the rebuild)", name, got)
	}
	if first, rebuild := strings.Index(lease, "image_lock || exit 1"), strings.Index(lease, "make docker-build"); first < 0 || rebuild < first {
		t.Errorf("%s's lease step rebuilds before it takes the image lock", name)
	}
	if strings.Contains(j, "IT_IMAGE: ") {
		t.Errorf("%s still names the integration image by its run", name)
	}
	// Every re-tag of the leased id runs under the image lock.
	const retag = `docker tag "$IT_LEASE_ID" "$IT_IMAGE"`
	var scripts strings.Builder // the run blocks, without the comments about them
	for _, run := range steps {
		for _, l := range strings.Split(run, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(l), "#") {
				scripts.WriteString(l + "\n")
			}
		}
	}
	if !strings.Contains(scripts.String(), retag) {
		t.Errorf("%s never re-tags the leased id as IT_IMAGE", name)
	}
	for rest := scripts.String(); ; {
		at := strings.Index(rest, retag)
		if at < 0 {
			break
		}
		window := rest[max(0, at-450):at]
		if !strings.Contains(window, `. "$RUNNER_TEMP/image-lock.sh"`) || !strings.HasSuffix(strings.TrimSpace(window), "image_lock || exit 1") {
			t.Errorf("%s re-tags without sourcing image-lock.sh and taking the lock first", name)
		}
		if after := rest[at+len(retag):]; !strings.HasPrefix(strings.TrimSpace(after), "image_unlock") {
			t.Errorf("%s does not drop the image lock right after the re-tag", name)
		}
		rest = rest[at+len(retag):]
	}
	teardown := steps["Tear down"]
	if !strings.Contains(teardown, `docker rm "$IT_LEASE"`) {
		t.Errorf("%s's teardown does not remove its lease", name)
	}
	if strings.Contains(teardown, "docker image rm") || strings.Contains(teardown, "docker rmi") {
		t.Errorf("%s's teardown removes the shared integration image", name)
	}
}

// What the Security Scan and Build jobs ran on the runner now runs in the
// image job, and what their uploads read comes back through CI_OUT. (The unit
// legs and their gates: TestUnitTiers.)
func TestImageJobCarriesTheChecksThatLeftTheRunner(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	image := job(t, ci, "image")
	steps := stepRun(t, image)
	// The lint-class steps are the lint job's.
	lint := job(t, ci, "lint")
	for name, run := range stepRun(t, lint) {
		steps[name] = run
	}
	for name, want := range map[string]string{
		"Require the analysis tools at their pins (toolchain image)": `make ci-toolchain-run CMD="go run ./test/tools/require-tool golangci-lint $GOLANGCI_LINT_VERSION github.com/golangci/golangci-lint/v2/cmd/golangci-lint && go run ./test/tools/require-tool gosec $GOSEC_VERSION github.com/securego/gosec/v2/cmd/gosec && go run ./test/tools/require-tool govulncheck $GOVULNCHECK_VERSION golang.org/x/vuln/cmd/govulncheck"`,
		"Linux binaries and 32-bit vet (toolchain image)":            `make ci-toolchain-run CMD="make build-linux vet-32bit" CI_OUT="luks-linux-amd64 luks-linux-arm64"`,
		"Assert every build tag selects code":                        `make ci-toolchain-run CMD="make assert-build-tags GO_BUILD_TAGS='$GO_BUILD_TAGS'"`,
	} {
		if strings.TrimSpace(steps[name]) != want {
			t.Errorf("step %q runs %q, want %q", name, steps[name], want)
		}
	}
	if !strings.Contains(image, "path: luks-linux-*") {
		t.Error(`the image job's uploads lack "path: luks-linux-*"`)
	}
	// The unit profile is the Race job's upload now (TestImageJobRunsNoSeparateMakeTest).
	if !strings.Contains(job(t, ci, "test-race"), "path: coverage.out") {
		t.Error(`the Race job's uploads lack "path: coverage.out"`)
	}
	// Nothing goes to code scanning, and no step or value names a runner Go
	// version. The template's comments may use these words, so they are dropped.
	code := stripComments(ci)
	for _, ban := range []string{"upload-sarif", "security-events", "GOSEC_EXTRA", "GO_VERSION"} {
		if strings.Contains(code, ban) {
			t.Errorf("ci.yml still carries %q", ban)
		}
	}
	// The pin assertion runs before the lint it vouches for. From
	// v1.42 make security runs in scans.yml, in a toolchain image built from
	// the same pin file.
	pins := strings.Index(lint, "name: Require the analysis tools")
	if pins < 0 || pins > strings.Index(lint, "name: make lint") {
		t.Error("the tool pins are not asserted before make lint runs")
	}
	mk := readFile(t, "Makefile")
	for _, want := range []string{"VET_32BIT_ARCHES := 386 arm", "GOOS=linux GOARCH=$$arch $(GO) vet ./...", "LINUX_ARCHES := amd64 arm64"} {
		if !strings.Contains(mk, want) {
			t.Errorf("the Makefile lacks %q", want)
		}
	}
}

// trivy image fails on fixable CRITICAL and HIGH with --ignore-unfixed on the OS layer; trivy fs never takes --ignore-unfixed.
func TestImageJobGatesFixableFindings(t *testing.T) {
	// The scan runs in scans.yml, on main.
	run := stepRun(t, job(t, scansWorkflow(t), "scans"))["trivy image (integration image)"]
	cmd := ""
	for _, line := range strings.Split(run, "\n") {
		if i := strings.Index(line, "trivy image "); i >= 0 {
			cmd = line[i:]
		}
	}
	if !strings.HasPrefix(cmd, "trivy image --input it-image.tar") {
		t.Fatalf("scans.yml does not scan the integration image with trivy image: %q", run)
	}
	for _, flag := range []string{"--ignore-unfixed", "--severity CRITICAL,HIGH", "--exit-code 1"} {
		if !regexp.MustCompile(`(^|\s)` + regexp.QuoteMeta(flag) + `(\s|"|$)`).MatchString(cmd) {
			t.Errorf("trivy image lacks %s: %q", flag, cmd)
		}
	}
}

func TestTrivyFSNeverIgnoresUnfixed(t *testing.T) {
	makefile := readFile(t, "Makefile")
	fs := 0
	for _, line := range strings.Split(makefile, "\n") {
		if !strings.Contains(line, " fs ") || !strings.Contains(strings.ToLower(line), "trivy") {
			continue
		}
		fs++
		if strings.Contains(line, "--ignore-unfixed") {
			t.Errorf("a Makefile trivy fs line ignores unfixed findings: %q", strings.TrimSpace(line))
		}
	}
	if fs == 0 {
		t.Fatal("the Makefile has no trivy fs invocation")
	}
	security := stepRun(t, job(t, scansWorkflow(t), "scans"))["make security (toolchain image)"]
	if strings.Contains(security, "--ignore-unfixed") || strings.Contains(security, "TRIVY") {
		t.Errorf("the make security step passes trivy options: %q", security)
	}
}

func TestIntegrationJobRunsUnderCompose(t *testing.T) {
	it := job(t, readFile(t, ".github/workflows/ci.yml"), "integration")
	steps := stepRun(t, it)
	// The step re-tags the leased id under the image lock, then runs.
	run := steps["make integration-test (integration image)"]
	runAt := strings.Index(run, "\n          "+`make integration-test MODULE_ENV_FILE="$RUNNER_TEMP/gomodauth.env" IT_PROJECT="$IT_PROJECT" IT_IMAGE="$IT_IMAGE" GO_BUILD_TAGS="$GO_BUILD_TAGS"`)
	if tagAt := strings.Index(run, `docker tag "$IT_LEASE_ID" "$IT_IMAGE"`); runAt < 0 || tagAt < 0 || tagAt > runAt {
		t.Error("the integration job does not run make integration-test with the job's project and image")
	}
	if line, _, _ := strings.Cut(strings.TrimLeft(run[max(runAt, 0):], "\n "), "\n"); line != `make integration-test MODULE_ENV_FILE="$RUNNER_TEMP/gomodauth.env" IT_PROJECT="$IT_PROJECT" IT_IMAGE="$IT_IMAGE" GO_BUILD_TAGS="$GO_BUILD_TAGS" SHARD="$SHARD"` {
		t.Error("the integration job does not pass its shard to make integration-test")
	}
	// Three shards, a matrix on SHARD, each in its own stack and artifact.
	for _, want := range []string{
		"IT_PROJECT: go-luks2-ci-${{ github.run_id }}-${{ github.run_attempt }}-s${{ matrix.shard }}\n",
		"ITEST_CONTAINER: go-luks2-ci-${{ github.run_id }}-${{ github.run_attempt }}-s${{ matrix.shard }}-itest\n",
		"      SHARD: ${{ matrix.shard != 0 && matrix.shard || '' }}\n",
		"    strategy:   # CUSTOMIZE: sharded on github.com, one leg on the forge\n      fail-fast: false\n      matrix:\n        shard: ${{ fromJSON(github.server_url == 'https://github.com' && '[1, 2, 3]' || '[0]') }}\n",
		"name: coverage-integration-${{ matrix.shard }}",
	} {
		if !strings.Contains(it, want) {
			t.Errorf("the integration job lacks %q", want)
		}
	}
	itImageNamedAndLeased(t, "integration", it)
	teardown := it[strings.Index(it, "name: Tear down"):]
	if !strings.Contains(teardown, "if: always()") ||
		!strings.Contains(teardown, `-p "$IT_PROJECT" down --volumes`) {
		t.Error("the integration job's teardown does not take the compose project down under always()")
	}
}

// TestIntegrationCoverageGatesUnitAndEveryShard: the combined tier is gated
// once, after the shards, over coverage-unit and all three shard profiles, in
// the toolchain image.
func TestIntegrationCoverageGatesUnitAndEveryShard(t *testing.T) {
	cov := job(t, readFile(t, ".github/workflows/ci.yml"), "integration-coverage")
	// test-race uploads coverage-unit; the image job no longer does.
	for _, need := range []string{"preflight", "test-race", "integration"} {
		if !contains(needs(t, cov), need) {
			t.Errorf("integration-coverage does not need %s", need)
		}
	}
	if contains(needs(t, cov), "image") {
		t.Error("integration-coverage still waits for the image job, which uploads no unit profile")
	}
	for _, want := range []string{
		"          pattern: coverage-unit-*   # CUSTOMIZE (go-luks2, #613): one profile per race shard\n",
		"          pattern: coverage-integration-*\n",
		`run: make ci-toolchain-run CMD="make coverage-combined-gate COVERAGE_COMBINED_PROFILES='profiles/coverage-unit-1/coverage.out profiles/coverage-unit-2/coverage.out profiles/coverage-unit-3/coverage.out profiles/coverage-integration-1/coverage-integration.out profiles/coverage-integration-2/coverage-integration.out profiles/coverage-integration-3/coverage-integration.out'"` + "\n",
	} {
		if !strings.Contains(cov, want) {
			t.Errorf("integration-coverage lacks %q", want)
		}
	}
}

// TestSoakLoopsTheIntegrationSuite: ci-template v1.24's Soak loops the
// integration suite in the integration image for SOAK_MINUTES, each iteration
// its own compose project, and holds a lease on the image like the jobs that
// share it.
func TestSoakLoopsTheIntegrationSuite(t *testing.T) {
	soak := job(t, readFile(t, ".github/workflows/ci.yml"), "soak")
	for _, want := range []string{
		"SOAK_MINUTES: 30",
		"SOAK_TARGET: integration-test",
		"IT_PROJECT: ${{ github.event.repository.name }}-ci-${{ github.run_id }}-${{ github.run_attempt }}-soak",
	} {
		if !regexp.MustCompile(`(?m)^      ` + regexp.QuoteMeta(want) + `(\s+#.*)?$`).MatchString(soak) {
			t.Errorf("the soak job's env lacks %q", want)
		}
	}
	itImageNamedAndLeased(t, "soak", soak)
	run := stepRun(t, soak)["Soak (integration suite, looped)"]
	for _, want := range []string{`make "$SOAK_TARGET"`, `IT_IMAGE="$IT_IMAGE"`, `IT_PROJECT="$p"`, `-p "$p" down --volumes`} {
		if !strings.Contains(run, want) {
			t.Errorf("the soak loop lacks %q", want)
		}
	}
}

// Both jobs reap first, and neither installs a toolchain on the runner: every
// stage they run is in the image.
func TestImageAndIntegrationJobsUseNoRunnerToolchain(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	for _, name := range toolchainJobs {
		j := job(t, ci, name)
		if strings.Contains(j, "setup-go") {
			t.Errorf("%s sets up Go on the runner; its stages run in the image", name)
		}
		if strings.Contains(j, "apt-get") {
			t.Errorf("%s installs a tool on the runner; the image carries it", name)
		}
		// Forge credentials, then LAN addresses, are masked before any other step; then stale stacks
		// are reaped. Between them a hosted job may free its disk in the background (v1.86.0) and
		// the job may scope the host caches it uses (v1.85.0); neither touches a stack.
		named := regexp.MustCompile(`(?m)^      - name: (.+)$`).FindAllStringSubmatch(j, 5)
		for _, between := range []string{"Free the hosted runner's disk in the background (v1.86.0)", "Scope the host caches by trust class (v1.85.0)"} {
			if len(named) > 2 && named[2][1] == between {
				named = append(named[:2], named[3:]...)
			}
		}
		if len(named) < 3 || named[0][1] != "Mask the forge credentials" || named[1][1] != "Mask the LAN addresses" || named[2][1] != "Reap stale CI stacks" {
			t.Errorf("%s does not start by masking the credentials and the LAN addresses, then reaping: %v", name, named)
		}
		steps := stepRun(t, j)
		if strings.TrimSpace(steps["Mask the LAN addresses"]) != "make ci-mask-lan" {
			t.Errorf("%s does not mask the LAN addresses with make ci-mask-lan", name)
		}
		if !strings.Contains(steps["Mask the forge credentials"], `echo "::add-mask::$val"`) {
			t.Errorf("%s's first step does not mask the credentials", name)
		}
		if strings.TrimSpace(steps["Reap stale CI stacks"]) != "make ci-reap-stacks" {
			t.Errorf("%s does not reap with make ci-reap-stacks", name)
		}
	}
}

// cacheClass is ci-template v1.22's trust class for the cache volumes: only
// main's own runs, a push to it or (v1.23) its schedule, write the caches
// main's build reads (ci-standard.md §6); v1.85.0: a merge_group run is
// `mq`, apart from the `pr` caches a pull request writes.
const cacheClass = `CI_CACHE_CLASS: ${{ (github.event_name == 'push' || github.event_name == 'schedule') && 'main' || github.event_name == 'merge_group' && 'mq' || 'pr' }}`

// TestToolchainStagesCacheByTrustClass: ci-template v1.22. Every job that runs
// a stage through ci-toolchain-run -- the image job as the template has it,
// and the race, FIPS and merged-tree jobs, which run in the same image the
// same way -- names the cache class the recipe mounts its volumes under.
func TestToolchainStagesCacheByTrustClass(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	if !strings.HasPrefix(ci, ciHeader+"\n") {
		t.Errorf("ci.yml does not declare ci-template v1.85.1: %.70q", ci)
	}
	for _, name := range []string{"lint", "image", "merge-check", "test-race", "fips"} {
		j := job(t, ci, name)
		if !strings.Contains(j, "make ci-toolchain-run ") {
			t.Errorf("%s runs no stage in the toolchain image", name)
		}
		if !regexp.MustCompile(`(?m)^      ` + regexp.QuoteMeta(cacheClass) + `(\s+#.*)?$`).MatchString(j) {
			t.Errorf("%s's env does not set %s", name, cacheClass)
		}
	}
	for _, name := range toolchainJobs {
		j := job(t, ci, name)
		if strings.Contains(j, "make ci-toolchain-run ") && !strings.Contains(j, cacheClass) {
			t.Errorf("%s runs ci-toolchain-run without a cache class", name)
		}
	}
}

// hostedGoCacheJobs maps each job that compiles Go in the toolchain image to
// its hosted Go cache class, GO_CACHE_JOB (ci-template v1.85.0, ruling 1906):
// one class per build-flag set. Merged Tree, on pull requests only, restores
// the image job's `unit` entries and never saves.
var hostedGoCacheJobs = map[string]string{
	"lint": "lint", "image": "unit", "merge-check": "unit", "test-race": "race",
	"integration-coverage": "cover", "fips": "fips",
}

// hostedGoCacheClasses is the number of classes a run on main saves; with two
// toolchain generations each, at most CI_GO_CACHE_MAX_MB, they stay under the
// repository's 10 GB.
const (
	hostedGoCacheClasses = 5
	hostedGoCacheMaxMB   = 1000
)

const (
	hostedGoCacheRestore = "uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0\n"
	hostedGoCacheSave    = "uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0\n"
	hostedGoCacheKey     = "          key: ${{ steps.gocache.outputs.prefix }}${{ hashFiles('**/go.sum') }}-${{ steps.gocache.outputs.tags }}\n"
	// onMain is the save steps' condition: a push to main or its schedule,
	// never a pull request or a merge_group run.
	onMain = "github.ref == 'refs/heads/main' && (github.event_name == 'push' || github.event_name == 'schedule')"
)

// TestHostedGoCache pins the v1.85.0 hosted Go cache: on a GitHub-hosted
// runner only, each toolchain job names its class and restores
// runner.temp/go-cache with actions/cache/restore before its first toolchain
// stage, in every event class, and hands the directory to `make
// ci-toolchain-run` as CI_GO_CACHE_DIR; only a run on main saves, with
// actions/cache/save, after bounding the entry to CI_GO_CACHE_MAX_MB.
func TestHostedGoCache(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	if n := strings.Count(ci, "actions/cache@"); n != 0 {
		t.Errorf("ci.yml uses actions/cache %d times; v1.85.0 restores in every event and saves on main only", n)
	}
	if n := strings.Count(ci, hostedGoCacheRestore); n != len(hostedGoCacheJobs) {
		t.Errorf("ci.yml has %d hosted Go cache restores, want %d (one per toolchain job)", n, len(hostedGoCacheJobs))
	}
	saved := map[string]bool{}
	for id, class := range hostedGoCacheJobs {
		j := job(t, ci, id)
		name := strings.Index(j, "- name: Name the hosted Go cache (v1.85.0)\n")
		if name < 0 {
			t.Errorf("job %s has no step naming the hosted Go cache", id)
			continue
		}
		block, _, _ := strings.Cut(j[name:], "\n\n")
		for _, want := range []string{
			"id: gocache", "github.server_url == 'https://github.com'", "runner.environment == 'github-hosted'",
			"          GO_CACHE_JOB: " + class + "   # ",
			// v1.85.2: the content hash alone, never the local tag's tag.
			"hash=$(make -s ci-image-cache-hash IMAGE_FAMILY=toolchain)",
			`echo "prefix=go-$GO_CACHE_JOB-$RUNNER_OS-$hash-"`,
			`echo "CI_GO_CACHE_DIR=$RUNNER_TEMP/go-cache"`,
		} {
			if !strings.Contains(block, want) {
				t.Errorf("job %s's hosted Go cache name step lacks %q:\n%s", id, want, block)
			}
		}
		restore := strings.Index(j, "- name: Restore the hosted Go cache (v1.85.0)\n")
		rblock := ""
		if restore >= 0 {
			rblock, _, _ = strings.Cut(j[restore:], "\n\n")
		}
		for _, want := range []string{"if: ${{ steps.gocache.outputs.prefix != '' }}", hostedGoCacheRestore, hostedGoCacheKey} {
			if !strings.Contains(rblock, want) {
				t.Errorf("job %s's restore lacks %q:\n%s", id, want, rblock)
			}
		}
		if stage := strings.Index(j, "run: make ci-toolchain-run"); restore < name || stage < restore {
			t.Errorf("job %s: the cache is not named, then restored, before the first toolchain stage", id)
		}
		save := strings.Index(j, "- name: Save the hosted Go cache (v1.85.0)\n")
		if id == "merge-check" {
			if save >= 0 || strings.Contains(j, hostedGoCacheSave) {
				t.Errorf("job %s runs on pull requests only and saves a Go cache", id)
			}
			continue
		}
		saved[class] = true
		bound := strings.Index(j, "- name: Bound the hosted Go cache (v1.85.0)\n")
		if bound < 0 || save < bound {
			t.Errorf("job %s does not bound, then save, its Go cache", id)
			continue
		}
		bblock, _, _ := strings.Cut(j[bound:], "\n\n")
		sblock, _, _ := strings.Cut(j[save:], "\n\n")
		for _, b := range []string{bblock, sblock} {
			if !strings.Contains(b, onMain) || strings.Contains(b, "always()") || strings.Contains(b, "!"+cancelFunc) {
				t.Errorf("job %s saves its Go cache other than on main after every stage passed:\n%s", id, b)
			}
		}
		if !strings.Contains(bblock, fmt.Sprintf("CI_GO_CACHE_MAX_MB: %d   # ", hostedGoCacheMaxMB)) {
			t.Errorf("job %s's bound is not CI_GO_CACHE_MAX_MB %d:\n%s", id, hostedGoCacheMaxMB, bblock)
		}
		if !strings.Contains(sblock, hostedGoCacheSave) || !strings.Contains(sblock+"\n", hostedGoCacheKey) || !strings.Contains(sblock, "steps.gobound.outputs.save == 'true'") {
			t.Errorf("job %s's save is not the bounded actions/cache/save under the restore's key:\n%s", id, sblock)
		}
		if teardown := strings.Index(j, "- name: Tear down\n"); teardown < save {
			t.Errorf("job %s saves its Go cache after its teardown", id)
		}
	}
	if len(saved) != hostedGoCacheClasses {
		t.Errorf("a run on main saves %d Go cache classes (%v), want %d", len(saved), saved, hostedGoCacheClasses)
	}
	if hostedGoCacheClasses*2*hostedGoCacheMaxMB > 10000 {
		t.Errorf("%d classes x 2 toolchain generations x %d MB exceed the repository's 10 GB", hostedGoCacheClasses, hostedGoCacheMaxMB)
	}
	for _, id := range []string{"preflight", "toolchain", "integration-image", "integration", "soak", "publish-integration-image", "ci-gate"} {
		if strings.Contains(job(t, ci, id), "actions/cache") {
			t.Errorf("job %s compiles nothing in the toolchain image and touches a Go cache", id)
		}
	}
}

// TestImageJobTrimsTheCachesBeforeTheStages: ci-template v1.22's `Trim the CI
// caches` step, as `make ci-trim-caches`, comes right after the image build
// and before any stage adds to the volumes.
func TestImageJobTrimsTheCachesBeforeTheStages(t *testing.T) {
	j := job(t, readFile(t, ".github/workflows/ci.yml"), "image")
	var names []string
	for _, m := range regexp.MustCompile(`(?m)^      - name: (.+)$`).FindAllStringSubmatch(j, -1) {
		names = append(names, m[1])
	}
	steps := stepRun(t, j)
	trim, firstStage := -1, -1
	for i, n := range names {
		if n == "Trim the CI caches" {
			trim = i
		}
		if firstStage < 0 && strings.Contains(steps[n], "make ci-toolchain-run ") {
			firstStage = i
		}
	}
	// The lease is taken between build and trim, and image history is checked before the trim.
	if trim < 2 || names[trim-1] != "Check the images carry no private address" ||
		names[trim-2] != "Build the toolchain image" {
		t.Fatalf("Trim the CI caches does not follow the image build: %v", names)
	}
	if firstStage < 0 || trim > firstStage {
		t.Errorf("Trim the CI caches (step %d) is not before the first stage (step %d): %v", trim, firstStage, names)
	}
	if got := strings.TrimSpace(steps["Trim the CI caches"]); got != "make ci-trim-caches" {
		t.Errorf("Trim the CI caches runs %q, want make ci-trim-caches", got)
	}
	block := j[strings.Index(j, "- name: Trim the CI caches"):]
	block, _, _ = strings.Cut(block, "\n\n")
	if !strings.Contains(block, "\n        if: ${{ !cancelled() && env.TOOLCHAIN_IMAGE != '' }}\n") { //nolint:misspell // the Actions function's spelling, not prose
		t.Errorf("Trim the CI caches is not conditioned as the template's:\n%s", block)
	}
	if strings.Contains(block, "continue-on-error") {
		t.Error("Trim the CI caches hides a failure; the recipe itself never fails")
	}
}

// toolchainJobs are the jobs that build the devcontainer images and run their
// stages in them (those that need more than the hosted runner's stock disk
// free it first: freeDiskThresholds).
var toolchainJobs = []string{"lint", "image", "integration-image", "integration", "soak", "test-race", "fips", "merge-check"}

// TestNoStepPrintsTheCredentials: ci-template v1.21.1 after a forge token
// printed in a run. No step prints the credential file or the job
// environment, and nothing traces the shell. Comment lines run nothing, and
// the template's name what a step must not do, so they are dropped first.
func TestNoStepPrintsTheCredentials(t *testing.T) {
	ci := stripComments(readFile(t, ".github/workflows/ci.yml"))
	for _, ban := range []*regexp.Regexp{
		regexp.MustCompile(`(?m)^\s*(printenv|env)\s*($|[|>])`),
		regexp.MustCompile(`(?m)\bset -[a-z]*x`),
		regexp.MustCompile(`(cat|less|head|tail)\s+"?\$RUNNER_TEMP/gomodauth\.env`),
	} {
		if m := ban.FindString(ci); m != "" {
			t.Errorf("ci.yml prints what it must not: %q", m)
		}
	}
}

// runnerJobs are exempt from the rule below. Since ci-template v1.21 only CI
// Gate is: it reads `needs` and runs no stage. Lint is an image-job step, and
// Race, FIPS and Merged Tree run in the toolchain image like the stages.
// ci-template v1.78's template-harness is the other: it sets up Go on a
// hosted runner because the toolchain image has no python3.
var runnerJobs = []string{"ci-gate", "template-harness"}

// runnerTargets are the make targets other jobs may run on the runner directly; everything else is a CMD for ci-toolchain-run, and Soak's $SOAK_TARGET comes from its env.
var runnerTargets = []string{
	"ci-toolchain-run", "ci-reap-stacks", "ci-trim-caches", "docker-build", "docker-build-toolchain",
	"docker-build-integration", "toolchain-image", "it-image", "apk-index-sum", "apt-index-sum", "integration-test",
	"ci-mask-lan", "ci-image-history", "ci-image-cache-pull",
	"ci-image-cache-resolve", "ci-image-cache-save", "ci-image-cache-publish", // ci-template v1.85.0
	"ci-free-disk", "ci-go-list-cmd", // ci-template v1.86.0
	"ci-image-cache-hash", // ci-template v1.85.2: the hosted Go cache key
}

var (
	// setupGo is a step that installs Go on the runner.
	setupGo = regexp.MustCompile(`(?m)^\s*(-\s+)?uses:\s*actions/setup-go@`)
	// quotedVar is a quoted make variable: CMD, what ci-toolchain-run runs in
	// the image, and the other quoted values, which hold no command.
	quotedVar = regexp.MustCompile(`\b([A-Z_][A-Z0-9_]*)=("[^"]*"|'[^']*')`)
	// makeCall is a make invocation up to the end of its shell command.
	makeCall = regexp.MustCompile(`(?:^|[\s(])make\s+([^;&|)\n]*)`)
	// optionalArg is a make argument held whole in a shell variable and
	// passed only when set, as the image builds pass GO_BUILD_PROXY
	// (ci-template v1.29.4): ${bp:+"$bp"}, where bp is VAR=value.
	optionalArg = regexp.MustCompile(`^\$\{[a-z_]+:\+"\$[a-z_]+"\}$`)
	// goTool is the go command running anything on the runner.
	goTool = regexp.MustCompile(`(?:^|[\s(;&|])go\s+(build|test|vet|run|install|generate|mod|tool)\b`)
)

// runnerViolations lists what a job's steps run on the runner that is not
// docker or a runnerTargets target: a Go setup, the go command, or any other
// make target.
func runnerViolations(t *testing.T, jobText string) []string {
	t.Helper()
	var bad []string
	if setupGo.MatchString(jobText) {
		bad = append(bad, "sets up Go on the runner")
	}
	// Every step's run text, named or not: stepRun keys by name, and a step
	// without one would pass unread.
	for i, block := range strings.Split(jobText, "\n      - ")[1:] {
		name := fmt.Sprintf("#%d", i+1)
		if m := regexp.MustCompile(`(?m)^name: (.+)$`).FindStringSubmatch(block); m != nil {
			name = m[1]
		}
		at := regexp.MustCompile(`(?m)^(?:\s*)run: `).FindStringIndex(block)
		if at == nil {
			continue
		}
		run := block[at[1]:]
		if !strings.HasPrefix(run, "|") {
			run, _, _ = strings.Cut(run, "\n")
		}
		var lines []string
		for _, l := range strings.Split(regexp.MustCompile(`\\\n\s*`).ReplaceAllString(run, " "), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(l), "#") {
				lines = append(lines, l)
			}
		}
		text := quotedVar.ReplaceAllString(strings.Join(lines, "\n"), "$1=_")
		if m := goTool.FindString(text); m != "" {
			bad = append(bad, fmt.Sprintf("step %q runs %q on the runner", name, strings.TrimSpace(m)))
		}
		for _, m := range makeCall.FindAllStringSubmatch(text, -1) {
			for _, word := range strings.Fields(m[1]) {
				if strings.HasPrefix(word, "-") || strings.Contains(word, "=") || optionalArg.MatchString(word) {
					continue
				}
				if v := regexp.MustCompile(`^"?\$\{?([A-Z_][A-Z0-9_]*)\}?"?$`).FindStringSubmatch(word); v != nil {
					// A target named by a variable of the job's env.
					if e := regexp.MustCompile(`(?m)^      ` + v[1] + `: (\S+)(?:\s+#.*)?$`).FindStringSubmatch(jobText); e != nil {
						word = e[1]
					}
				}
				if !contains(runnerTargets, word) {
					bad = append(bad, fmt.Sprintf("step %q runs make %s on the runner", name, word))
				}
			}
		}
	}
	sort.Strings(bad)
	return bad
}

// The CI standard: every stage runs in the devcontainer image built at the
// commit under test -- the toolchain stages through ci-toolchain-run, the
// integration suite under compose -- and none on the runner. Every job but
// runnerJobs is held to it, so a new job, or a step moved back onto the
// runner, fails here.
func TestNoStageRunsOnTheRunner(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	for _, id := range jobIDs(t, ci) {
		if contains(runnerJobs, id) {
			continue
		}
		for _, v := range runnerViolations(t, job(t, ci, id)) {
			t.Errorf("job %s %s", id, v)
		}
	}
}

// The check itself, on the shapes it must refuse and the ones it must pass.
func TestRunnerViolationsReadsTheSteps(t *testing.T) {
	for _, tc := range []struct {
		name, job string
		bad       int
	}{
		{"in the image", "  j:\n    steps:\n      - name: a\n        run: make ci-toolchain-run CMD=\"make test && go vet ./...\" CI_OUT=\"x y\"\n", 0},
		{"image tag and compose", "  j:\n    steps:\n      - name: a\n        run: |\n          make docker-build-toolchain X=\"$Y\"\n          echo \"T=$(make -s toolchain-image)\"\n          make integration-test IT_PROJECT=\"$P\"\n", 0},
		{"a comment", "  j:\n    steps:\n      - name: a\n        run: |\n          # make test, go build\n          make ci-reap-stacks\n", 0},
		{"a nameless step", "  j:\n    steps:\n      - run: make test\n", 1},
		{"setup-go", "  j:\n    steps:\n      - uses: actions/setup-go@0123 # v6\n", 1},
		{"go build", "  j:\n    steps:\n      - name: a\n        run: go build -o x ./cmd/luks2\n", 1},
		{"go vet, continued", "  j:\n    steps:\n      - name: a\n        run: |\n          GOARCH=arm \\\n            go vet ./...\n", 1},
		{"a stage target", "  j:\n    steps:\n      - name: a\n        run: make gosec GOSEC_EXTRA=\"-fmt=sarif\"\n", 1},
		{"a second target", "  j:\n    steps:\n      - name: a\n        run: make ci-reap-stacks test\n", 1},
		{"an optional proxy argument", "  j:\n    steps:\n      - name: a\n        run: make docker-build-toolchain ${bp:+\"$bp\"} X=\"$Y\"\n", 0},
		{"a target in a variable that is not an argument", "  j:\n    steps:\n      - name: a\n        run: make ${bp} docker-build\n", 1},
	} {
		if got := runnerViolations(t, tc.job); len(got) != tc.bad {
			t.Errorf("%s: %d violations %v, want %d", tc.name, len(got), got, tc.bad)
		}
	}
}
