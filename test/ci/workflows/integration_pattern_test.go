package workflows

import (
	"regexp"
	"strings"
	"testing"
)

// integrationPattern returns the INTEGRATION_PATTERN env value of ci.yml,
// unquoted: the extended regex preflight's changed-files step matches each
// changed file of a ci:full pull request against with grep -qE.
func integrationPattern(t *testing.T) string {
	t.Helper()
	const key = "\n  INTEGRATION_PATTERN: '"
	ci := readFile(t, ".github/workflows/ci.yml")
	i := strings.Index(ci, key)
	if i < 0 {
		t.Fatal("ci.yml has no workflow-level INTEGRATION_PATTERN")
	}
	value, _, ok := strings.Cut(ci[i+len(key):], "'\n")
	if !ok || value == "" {
		t.Fatal("INTEGRATION_PATTERN is not a single-quoted value on one line")
	}
	return value
}

// TestIntegrationPatternCoversTheIntegrationPaths: a ci:full pull request
// runs Integration only when a changed file matches the pattern, so every
// file that can change an integration result must match, and docs and
// files the integration tests never read must not.
func TestIntegrationPatternCoversTheIntegrationPaths(t *testing.T) {
	pattern := integrationPattern(t)
	if pattern == "." {
		t.Fatal("INTEGRATION_PATTERN is still the template default '.'")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatalf("INTEGRATION_PATTERN does not compile: %v", err)
	}
	for _, f := range []string{
		"test/integration/luks2/format_test.go",
		"test/integration/seccomp.json",
		"test/internal/harness/system.go",
		"pkg/luks2/format.go",
		"internal/header/codec.go",
		"cmd/luks2/main.go",
		"go.mod",
		"go.sum",
		"Makefile",
		".dockerignore",
		"build/docker/devcontainer/Dockerfile",
		"build/docker/devcontainer/compose.yaml",
		"test/tools/docker-run/main.go",
		"test/tools/luks2-testreap/main.go",
		"test/tools/covergate/main.go",
		"coverage-floors.txt",
		".github/workflows/ci.yml",
	} {
		if !re.MatchString(f) {
			t.Errorf("INTEGRATION_PATTERN misses %s, which can change an integration result", f)
		}
	}
	for _, f := range []string{
		"README.md",
		"CHANGELOG.md",
		"docs/SPEC.md",
		"docs/volumes/engineering.md",
		"changelog.d/570-integration-pattern.md",
		"test/ci/workflows/draft_test.go",
		"test/tools/apidump/main.go",
		".github/workflows/release.yml",
		"mypkg/luks2/x.go",
		"Makefile.bak",
	} {
		if re.MatchString(f) {
			t.Errorf("INTEGRATION_PATTERN matches %s, which no integration test reads", f)
		}
	}
}
