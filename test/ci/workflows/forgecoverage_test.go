package workflows

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// The combined coverage gate on both Actions hosts. upload-artifact v4+
// refuses any server but github.com, so coverage profiles travel as artifacts
// only there: github.com runs three integration shards and gates their
// profiles with coverage-unit in integration-coverage; the self-hosted forge
// runs one unsharded integration leg whose container gates the combined tier
// where the profiles are (coverage-combined without SHARD).

const onGitHub = `if: github.server_url == 'https://github.com'`

// stepBlocks splits a workflow (or a job's text) into its steps' text, from
// each "- " step marker to the next.
func stepBlocks(text string) []string {
	return strings.Split(text, "\n      - ")[1:]
}

// stepNamed returns the text of the step called name in jobText.
func stepNamed(t *testing.T, jobText, name string) string {
	t.Helper()
	for _, block := range stepBlocks(jobText) {
		if strings.HasPrefix(block, "name: "+name+"\n") {
			return block
		}
	}
	t.Fatalf("no step %q", name)
	return ""
}

var coverageArtifact = regexp.MustCompile(`(?m)^          (?:name|pattern): (coverage-unit|coverage-integration-\S*)`)

// TestCoverageArtifactsTravelOnlyOnGitHub: every upload or download of
// coverage-unit or a coverage-integration-* profile runs only on github.com;
// on the forge such a step could never get or give its profile.
func TestCoverageArtifactsTravelOnlyOnGitHub(t *testing.T) {
	seen := map[string]int{}
	for _, block := range stepBlocks(readFile(t, ".github/workflows/ci.yml")) {
		if !strings.Contains(block, "actions/upload-artifact@") && !strings.Contains(block, "actions/download-artifact@") {
			continue
		}
		m := coverageArtifact.FindStringSubmatch(block)
		if m == nil {
			continue
		}
		kind := "download"
		if strings.Contains(block, "actions/upload-artifact@") {
			kind = "upload"
		}
		seen[kind]++
		if !strings.Contains(block, "github.server_url == 'https://github.com'") {
			t.Errorf("the %s of %s is not gated on github.com:\n%s", kind, m[1], block)
		}
	}
	// coverage-unit and the shard profiles: two uploads, two downloads.
	if seen["upload"] < 2 || seen["download"] < 2 {
		t.Errorf("coverage artifact steps found: %v; want the two uploads and two downloads", seen)
	}
}

// TestIntegrationCoverageOnTheForgeRequiresTheIntegrationLeg: the artifact
// gate runs only on github.com; on the forge one step passes only when the
// integration leg, which gated the combined tier in its container, succeeded.
func TestIntegrationCoverageOnTheForgeRequiresTheIntegrationLeg(t *testing.T) {
	cov := job(t, readFile(t, ".github/workflows/ci.yml"), "integration-coverage")
	for _, name := range []string{
		"Download the unit profiles",
		"Download the shard profiles",
		"Combined coverage gate, unit and three shards (toolchain image)",
	} {
		if !strings.Contains(stepNamed(t, cov, name), "        "+onGitHub) {
			t.Errorf("integration-coverage's %q is not gated on github.com", name)
		}
	}
	forge := stepNamed(t, cov, "Combined coverage gate ran in the integration container (forge)")
	for _, want := range []string{
		"        if: github.server_url != 'https://github.com'\n",
		"          INTEGRATION_RESULT: ${{ needs.integration.result }}\n",
		`if [ "$INTEGRATION_RESULT" != success ]; then`,
		"exit 1",
	} {
		if !strings.Contains(forge, want) {
			t.Errorf("the forge step of integration-coverage lacks %q", want)
		}
	}
	// The job itself runs on both hosts, so CI Gate's `full` check keeps its meaning.
	if !strings.Contains(cov, "runs-on: ${{ github.server_url == 'https://github.com' && fromJSON(needs.preflight.outputs.runner_docker) || 'bigdisk' }}") {
		t.Error("integration-coverage no longer runs on both Actions hosts")
	}
}

// TestForgeIntegrationLegIsUnshardedAndGatesLocally: on the forge the matrix
// is one leg, shard 0, with SHARD empty, so coverage-combined runs every
// integration package and gates unit plus integration coverage in the
// container; github.com keeps its three shards.
func TestForgeIntegrationLegIsUnshardedAndGatesLocally(t *testing.T) {
	it := job(t, readFile(t, ".github/workflows/ci.yml"), "integration")
	for _, want := range []string{
		"        shard: ${{ fromJSON(github.server_url == 'https://github.com' && '[1, 2, 3]' || '[0]') }}\n",
		"      SHARD: ${{ matrix.shard != 0 && matrix.shard || '' }}\n",
	} {
		if !strings.Contains(it, want) {
			t.Errorf("the integration job lacks %q", want)
		}
	}
	unsharded := makeDryRun(t, "coverage-combined")
	for _, want := range []string{
		"-coverprofile=coverage-combined-unit.out ./pkg/luks2 ./pkg/dmcrypt ./pkg/loop ./pkg/filesystem ./test/internal/harness ./internal/dm ./internal/keyring",
		"-tier combined -profile coverage-combined-unit.out -profile coverage-integration.out",
	} {
		if !strings.Contains(unsharded, want) {
			t.Errorf("coverage-combined without SHARD does not run %q", want)
		}
	}
	// Every integration package, each once.
	pkgs := regexp.MustCompile(`-coverprofile=coverage-integration\.out \\\n\s*(.*)`).FindStringSubmatch(unsharded)
	if pkgs == nil {
		t.Fatalf("coverage-combined without SHARD runs no integration suite:\n%s", unsharded)
	}
	count := map[string]int{}
	for _, p := range strings.Fields(pkgs[1]) {
		count[p]++
	}
	for _, p := range []string{
		"./test/internal/harness", "./test/integration/cli/...", "./test/integration/luks2/...",
		"./test/integration/loop/...", "./test/integration/wipe/...", "./test/integration/dmcrypt/...",
		"./test/integration/keyring/...", "./test/integration/header/...", "./test/integration/kdf/...",
		"./test/integration/device/...", "./test/integration/filesystem/...", "./test/integration/interop/...",
		"./pkg/luks2",
	} {
		if count[p] != 1 {
			t.Errorf("coverage-combined without SHARD runs %s %d times, want once", p, count[p])
		}
	}
	// A shard only writes its profile: integration-coverage gates the shards.
	sharded := makeDryRun(t, "coverage-combined", "SHARD=1")
	if strings.Contains(sharded, "-tier combined") || strings.Contains(sharded, "-coverprofile=coverage-combined-unit.out") {
		t.Errorf("coverage-combined SHARD=1 gates locally:\n%s", sharded)
	}
}

// makeDryRun prints the commands of `make -n args...` at the repository root,
// with no SHARD or COVERAGE_COMBINED_LOCAL inherited from the environment.
func makeDryRun(t *testing.T, args ...string) string {
	t.Helper()
	mk, err := exec.LookPath("make")
	if err != nil {
		t.Fatalf("make: %v", err)
	}
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SHARD=") && !strings.HasPrefix(kv, "COVERAGE_COMBINED_LOCAL=") && !strings.HasPrefix(kv, "MAKEFLAGS=") {
			env = append(env, kv)
		}
	}
	cmd := exec.Command(mk, append([]string{"-n", "--no-print-directory"}, args...)...) // #nosec G204 -- make from PATH; arguments are test constants
	cmd.Dir = repoRoot(t)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}
