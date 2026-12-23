package makefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lintStubLinter records each golangci-lint run's arguments, one line a run,
// and fails when LINT_STUB_FAIL is set, as a run that found an issue does.
const lintStubLinter = `#!/bin/sh
echo "$*" >> "$LINT_STUB_LOG"
[ -z "$LINT_STUB_FAIL" ] || { echo "stub: a lint issue" >&2; exit 1; }
exit 0
`

// lintWithStubs runs make lint with GO_BUILD_TAGS and GO_LINT_PKGS set, a
// stand-in golangci-lint and actionlint first on PATH, and the real go: the
// package filter is go list's. It returns the output, the golangci-lint
// runs and the error.
func lintWithStubs(t *testing.T, tags, pkgs string, fail bool) (out string, runs []string, err error) {
	t.Helper()
	bin := t.TempDir()
	log := filepath.Join(bin, "runs.log")
	if werr := os.WriteFile(filepath.Join(bin, "golangci-lint"), []byte(lintStubLinter), 0o700); werr != nil { // #nosec G306 -- an executable test fixture under t.TempDir()
		t.Fatalf("writing the golangci-lint stand-in: %v", werr)
	}
	if werr := os.WriteFile(filepath.Join(bin, "actionlint"), []byte("#!/bin/sh\nexit 0\n"), 0o700); werr != nil { // #nosec G306 -- an executable test fixture under t.TempDir()
		t.Fatalf("writing the actionlint stand-in: %v", werr)
	}
	set := map[string]string{
		"PATH":          bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"LINT_STUB_LOG": log,
	}
	drop := []string{"GO_TEST_PKGS", "GO_LINT_PKGS", "GO_BUILD_TAGS", "LINT_STUB_FAIL"}
	if fail {
		set["LINT_STUB_FAIL"] = "1"
	}
	stdout, stderr, err := runMakeErr(t, environ(drop, set), "--no-print-directory", "lint",
		"GO_BUILD_TAGS="+tags, "GO_LINT_PKGS="+pkgs)
	b, rerr := os.ReadFile(log) // #nosec G304 -- path built from t.TempDir
	if rerr != nil && !os.IsNotExist(rerr) {
		t.Fatal(rerr)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line != "" {
			runs = append(runs, line)
		}
	}
	return stdout + stderr, runs, err
}

// TestLintScopedSelectionSkipsTagOnlyPackages: a selection naming a package
// whose Go files all carry the integration tag lints it in the tagged pass
// only; the untagged pass, which would fail with "build constraints exclude
// all Go files", reads the rest of the selection and names what it skipped.
func TestLintScopedSelectionSkipsTagOnlyPackages(t *testing.T) {
	root := repoRoot(t)
	tagOnly := modulePath(t) + "/test/integration/cli"

	out, runs, err := lintWithStubs(t, "integration", "./pkg/luks2 ./test/integration/cli", false)
	if err != nil {
		t.Fatalf("make lint with a tag-only package in the selection failed: %v\n%s", err, out)
	}
	if len(runs) != 2 {
		t.Fatalf("golangci-lint ran %d times, want 2: %q\n%s", len(runs), runs, out)
	}
	untagged, tagged := runs[0], runs[1]
	if strings.Contains(untagged, "--build-tags") || !strings.Contains(untagged, filepath.Join(root, "pkg/luks2")) ||
		strings.Contains(untagged, "test/integration/cli") {
		t.Errorf("the untagged pass must read pkg/luks2 alone: %q", untagged)
	}
	if !strings.Contains(tagged, "--build-tags=integration") || !strings.Contains(tagged, "./pkg/luks2 ./test/integration/cli") {
		t.Errorf("the tagged pass must read the whole selection: %q", tagged)
	}
	if !strings.Contains(out, "untagged pass skips "+tagOnly) {
		t.Errorf("the output does not name the skipped package %s:\n%s", tagOnly, out)
	}

	// Nothing untagged left: the untagged pass is skipped, the tagged one runs.
	out, runs, err = lintWithStubs(t, "integration", "./test/integration/cli", false)
	if err != nil {
		t.Fatalf("make lint with only a tag-only package failed: %v\n%s", err, out)
	}
	if len(runs) != 1 || !strings.Contains(runs[0], "--build-tags=integration") {
		t.Errorf("golangci-lint runs = %q, want the tagged pass alone", runs)
	}
}

// TestLintScopedSelectionStillFails: the filter hides no error. A lint issue,
// an unknown package, and a tag-only package with no tags to lint it under
// each fail the target.
func TestLintScopedSelectionStillFails(t *testing.T) {
	if out, _, err := lintWithStubs(t, "integration", "./pkg/luks2 ./test/integration/cli", true); err == nil {
		t.Errorf("make lint passed although golangci-lint reported an issue:\n%s", out)
	}
	out, runs, err := lintWithStubs(t, "integration", "./does/not/exist ./pkg/luks2", false)
	if err == nil {
		t.Errorf("make lint passed with an unknown package in the selection:\n%s", out)
	}
	if len(runs) != 0 {
		t.Errorf("golangci-lint ran after go list failed: %q", runs)
	}
	if out, _, err := lintWithStubs(t, "", "./test/integration/cli", false); err == nil {
		t.Errorf("make lint without tags passed a selection it linted none of:\n%s", out)
	}
}
