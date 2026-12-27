package workflows

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ci-template v1.85.0 (rulings 1894 and 1901): each CI image is built at most
// once per run. The Makefile recipes `make ci-image-cache-resolve|pull|save|
// publish|hash` stand in for the template's ci-image-cache.sh; these tests run
// them against a stub docker, and pin how ci.yml's jobs take the run's one
// toolchain image.

// stubHandoverDocker stands in for docker on the handover path: `image
// inspect` prints STUB_ID as every image's id, `load` and `save` succeed (save
// writes the file), and every call is logged to $STUB_OUT/calls.
const stubHandoverDocker = `#!/bin/sh
printf '%s\n' "$*" >> "$STUB_OUT/calls"
case "$1" in
  load) exit 0 ;;
  image)
    case "$2" in
      inspect) printf '%s\n' "$STUB_ID"; exit 0 ;;
      rm) exit 0 ;;
    esac ;;
  save) : > "$3"; exit 0 ;;
  history) printf '%s\n' "${STUB_HISTORY:-}"; exit 0 ;;
esac
exit 1
`

// runImageCache runs one ci-image-cache recipe against stubHandoverDocker
// with env over a github.com job's environment, and returns its output, the
// docker calls it made and its exit error.
func runImageCache(t *testing.T, env map[string]string, args ...string) (log, calls string, err error) {
	t.Helper()
	mk, err := exec.LookPath("make")
	if err != nil {
		t.Fatalf("make: %v", err)
	}
	bin, out := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stubHandoverDocker), 0o700); err != nil { // #nosec G306 -- the stub must be executable
		t.Fatal(err)
	}
	vars := []string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"GITHUB_SERVER_URL=https://github.com",
		"GITHUB_REPOSITORY=example/repo",
		"STUB_OUT=" + out,
	}
	for k, v := range env {
		vars = append(vars, k+"="+v)
	}
	cmd := exec.Command(mk, append([]string{"-s", "--no-print-directory"}, args...)...) // #nosec G204 -- make from PATH; arguments are test constants
	cmd.Dir = repoRoot(t)
	cmd.Env = vars
	output, runErr := cmd.CombinedOutput()
	logged, _ := os.ReadFile(filepath.Join(out, "calls")) // #nosec G304 -- a file this test's stub wrote
	return string(output), string(logged), runErr
}

// TestImageCachePullTakesOnlyTheBuildersImage: a handed-over image loads and
// is taken only under the builder's image id; any other id, or a missing
// archive, fails the recipe and builds nothing.
func TestImageCachePullTakesOnlyTheBuildersImage(t *testing.T) {
	tar := filepath.Join(t.TempDir(), "toolchain.tar")
	if err := os.WriteFile(tar, []byte("image"), 0o600); err != nil {
		t.Fatal(err)
	}
	log, calls, err := runImageCache(t, map[string]string{"IMAGE_TAR": tar, "IMAGE_ID": "sha256:aa", "STUB_ID": "sha256:aa"}, "ci-image-cache-pull")
	if err != nil || !strings.Contains(log, "built once in this run") || !strings.Contains(calls, "load -q -i "+tar) {
		t.Errorf("the builder's image was not taken: %v\n%s\n%s", err, log, calls)
	}
	for name, env := range map[string]map[string]string{
		"another id":      {"IMAGE_TAR": tar, "IMAGE_ID": "sha256:aa", "STUB_ID": "sha256:bb"},
		"no id":           {"IMAGE_TAR": tar, "STUB_ID": "sha256:aa"},
		"missing archive": {"IMAGE_TAR": tar + ".gone", "IMAGE_ID": "sha256:aa", "STUB_ID": "sha256:aa"},
	} {
		log, calls, err := runImageCache(t, env, "ci-image-cache-pull")
		if err == nil {
			t.Errorf("%s: the handover was taken:\n%s", name, log)
		}
		if strings.Contains(calls, "build") || strings.Contains(calls, "pull") {
			t.Errorf("%s: the recipe built or pulled after a failed handover:\n%s", name, calls)
		}
	}
}

// TestImageCacheSavePrintsTheImageID: save writes the family's image to
// IMAGE_FILE and prints its id, which the consumers check. The toolchain
// family's tag needs no git checkout, so the test runs in the published tree.
func TestImageCacheSavePrintsTheImageID(t *testing.T) {
	file := filepath.Join(t.TempDir(), "toolchain.tar")
	log, calls, err := runImageCache(t, map[string]string{"STUB_ID": "sha256:cc"}, "ci-image-cache-save", "IMAGE_FAMILY=toolchain", "IMAGE_FILE="+file)
	if err != nil || strings.TrimSpace(log) != "sha256:cc" {
		t.Fatalf("save printed %q (%v), want the image id alone", log, err)
	}
	if !regexp.MustCompile(`(?m)^save -o ` + regexp.QuoteMeta(file) + ` go-luks2-toolchain:[0-9a-f]{16}$`).MatchString(calls) {
		t.Errorf("save did not write the toolchain image to IMAGE_FILE:\n%s", calls)
	}
	if _, _, err := runImageCache(t, map[string]string{"STUB_ID": "sha256:cc"}, "ci-image-cache-save"); err == nil {
		t.Error("save without IMAGE_FILE succeeded")
	}
	// ci-image-cache.sh v8 (ci-template v1.85.3): a hand-off is a workflow
	// artifact, so save checks the image's history first and writes nothing
	// for one that carries a private address.
	log, calls, err = runImageCache(t, map[string]string{"STUB_ID": "sha256:cc", "STUB_HISTORY": "RUN wget http://10.1.2.3/x"}, "ci-image-cache-save", "IMAGE_FAMILY=toolchain", "IMAGE_FILE="+file) // lab-string-ok: RFC 1918 masking fixture
	if err == nil || !strings.Contains(log, "refusing to save it") || strings.Contains(calls, "save -o ") {
		t.Errorf("save wrote an image whose history carries a private address: %v\n%s\n%s", err, log, calls)
	}
}

// TestImageCacheResolveIsReadOnly: without the job token resolve fails (the
// run builds once) and never touches the Docker daemon; an unknown family
// fails.
func TestImageCacheResolveIsReadOnly(t *testing.T) {
	_, calls, err := runImageCache(t, nil, "ci-image-cache-resolve")
	if err == nil {
		t.Error("resolve without GHCR_TOKEN succeeded")
	}
	if calls != "" {
		t.Errorf("resolve called docker:\n%s", calls)
	}
	if _, _, err := runImageCache(t, map[string]string{"GHCR_TOKEN": "x"}, "ci-image-cache-resolve", "IMAGE_FAMILY=release"); err == nil {
		t.Error("resolve took an unknown image family")
	}
}

// TestImageCacheHashPrintsTheContentHash: hash prints the tag of `make -s
// toolchain-image` alone (ci-image-cache.sh v7's `hash toolchain`, the hosted
// Go cache key), never touches the Docker daemon, and refuses an unknown
// family.
func TestImageCacheHashPrintsTheContentHash(t *testing.T) {
	image, _, err := runImageCache(t, nil, "toolchain-image")
	if err != nil {
		t.Fatalf("make -s toolchain-image: %v\n%s", err, image)
	}
	_, want, ok := strings.Cut(strings.TrimSpace(image), ":")
	if !ok || want == "" {
		t.Fatalf("make -s toolchain-image printed %q, not <name>:<tag>", image)
	}
	log, calls, err := runImageCache(t, nil, "ci-image-cache-hash", "IMAGE_FAMILY=toolchain")
	if err != nil {
		t.Fatalf("hash failed: %v\n%s", err, log)
	}
	if log != want+"\n" {
		t.Errorf("hash printed %q, want the content hash %q alone", log, want)
	}
	if calls != "" {
		t.Errorf("hash called docker:\n%s", calls)
	}
	if _, _, err := runImageCache(t, nil, "ci-image-cache-hash", "IMAGE_FAMILY=release"); err == nil {
		t.Error("hash took an unknown image family")
	}
}

// toolchainConsumers are the ci.yml jobs that take the run's one toolchain
// image (v1.85.1 adoption note (a)): the template's and the repository's own.
var toolchainConsumers = []string{"lint", "image", "integration-image", "merge-check", "test-race", "fips", "integration-coverage"}

// TestToolchainImageIsBuiltOncePerRun: every consumer needs the toolchain job,
// downloads its handover on a GitHub-hosted runner, pulls with IMAGE_REF,
// IMAGE_TAR and IMAGE_ID, and fails rather than build a second copy when it
// cannot take the image; the toolchain job alone builds and saves it.
func TestToolchainImageIsBuiltOncePerRun(t *testing.T) {
	ci := readFile(t, ".github/workflows/ci.yml")
	for _, id := range jobIDs(t, ci) {
		j := stripComments(job(t, ci, id))
		builds := strings.Contains(j, "make docker-build-toolchain ") || strings.Contains(j, "make docker-build ")
		if builds && id != "toolchain" && !contains(toolchainConsumers, id) && !contains([]string{"integration", "soak"}, id) {
			t.Errorf("job %s builds a CI image but takes no handover", id)
		}
	}
	tc := stripComments(job(t, ci, "toolchain"))
	if strings.Count(tc, "make docker-build-toolchain ") != 1 || !strings.Contains(tc, "make -s ci-image-cache-save IMAGE_FAMILY=toolchain ") {
		t.Error("the toolchain job does not build the image once and save it for the run")
	}
	if strings.Contains(tc, "packages:") {
		t.Error("the toolchain job holds a packages permission; only main's toolchain-image.yml writes the image")
	}
	for _, id := range toolchainConsumers {
		j := stripComments(job(t, ci, id))
		if !contains(needs(t, j), "toolchain") {
			t.Errorf("job %s takes the toolchain image and does not need the toolchain job", id)
		}
		for _, want := range []string{
			"- name: Download the run's toolchain image (v1.85.0)\n",
			"          IMAGE_REF: ${{ needs.preflight.outputs.toolchain_ref }}\n",
			"          IMAGE_TAR: ${{ (steps.dl_toolchain.outcome == 'success' || steps.dl_toolchain_retry.outcome == 'success') && format('{0}/handoff-toolchain/toolchain.tar', runner.temp) || '' }}   # v1.86.3\n",
			"          IMAGE_ID: ${{ needs.toolchain.outputs.id }}\n",
			"if make -s ci-image-cache-pull; then",
			"          HANDED_OVER: ${{ needs.preflight.outputs.toolchain_ref || needs.toolchain.outputs.artifact }}   # v1.85.0\n",
			"no job builds a second copy",
			"      packages: read",
		} {
			if !strings.Contains(j, want) {
				t.Errorf("job %s lacks %q", id, strings.TrimSpace(want))
			}
		}
		if guard, build := strings.Index(j, `if [ -n "$HANDED_OVER" ] && [ "$RUNNER_ENVIRONMENT" = github-hosted ]; then`), strings.Index(j, "make docker-build"); guard < 0 || build < guard {
			t.Errorf("job %s can build before it refuses a handover it could not take", id)
		}
	}
	for _, id := range []string{"integration", "soak"} {
		j := job(t, ci, id)
		if !contains(needs(t, j), "integration-image") || !strings.Contains(j, "if make -s ci-image-cache-pull IMAGE_FAMILY=it; then") {
			t.Errorf("job %s does not take the run's one integration image", id)
		}
	}
}
