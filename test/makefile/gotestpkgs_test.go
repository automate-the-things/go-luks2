package makefile

import (
	"strings"
	"testing"
)

// goTestPkgsSelection is the selection the tests pass through GO_TEST_PKGS.
const goTestPkgsSelection = "./internal/af ./internal/header"

// goTestPkgsCase is one target whose package arguments follow GO_TEST_PKGS,
// and the marker that finds its package-bearing command lines in make -n.
type goTestPkgsCase struct {
	target string
	extra  []string
	marker string
}

var goTestPkgsCases = []goTestPkgsCase{
	{target: "test", marker: "test -v "},
	{target: "test-unit", marker: "/go list "},
	{target: "test-verbose", marker: "test -v -race "},
	{target: "test-coverage", marker: "-covermode=atomic "},
	{target: "coverage-gate", marker: "/go list "},
	{target: "lint", extra: []string{"GO_BUILD_TAGS=integration"}, marker: "$LINTER run "},
}

// goTestPkgsLines runs make -n on the case with GO_TEST_PKGS set to pkgs
// (unset when pkgs is empty) and returns the lines carrying its marker.
func goTestPkgsLines(t *testing.T, c goTestPkgsCase, pkgs string) []string {
	t.Helper()
	args := append([]string{"--no-print-directory", "-n", c.target}, c.extra...)
	if pkgs != "" {
		args = append(args, "GO_TEST_PKGS="+pkgs)
	}
	stdout, stderr := runMake(t, environ([]string{"GO_TEST_PKGS", "GO_LINT_PKGS"}, nil), args...)
	var lines []string
	for _, line := range strings.Split(stdout, "\n") {
		if strings.Contains(line, c.marker) {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		t.Fatalf("make -n %s shows no line with %q:\n%s%s", c.target, c.marker, stdout, stderr)
	}
	return lines
}

// With GO_TEST_PKGS unset, the unit, race, coverage and lint targets run
// every package, as they did before the variable existed.
func TestGoTestPkgsUnsetRunsEveryPackage(t *testing.T) {
	for _, c := range goTestPkgsCases {
		t.Run(c.target, func(t *testing.T) {
			for _, line := range goTestPkgsLines(t, c, "") {
				if !strings.Contains(line, " ./...") {
					t.Errorf("make -n %s with GO_TEST_PKGS unset does not name ./...: %q", c.target, line)
				}
				if strings.Contains(line, "./internal/") {
					t.Errorf("make -n %s with GO_TEST_PKGS unset names a package: %q", c.target, line)
				}
			}
		})
	}
}

// With GO_TEST_PKGS set, those targets name only the selected packages.
func TestGoTestPkgsNamesOnlyTheSelection(t *testing.T) {
	for _, c := range goTestPkgsCases {
		t.Run(c.target, func(t *testing.T) {
			for _, line := range goTestPkgsLines(t, c, goTestPkgsSelection) {
				if strings.Contains(line, "./...") {
					t.Errorf("make -n %s with GO_TEST_PKGS set still names ./...: %q", c.target, line)
				}
				if !strings.Contains(line, " "+goTestPkgsSelection) {
					t.Errorf("make -n %s does not name the selection %q: %q", c.target, goTestPkgsSelection, line)
				}
			}
		})
	}
}

// The unit tier keeps ./pkg/luks2 in its own timed leg; a selection that does
// not name it skips that leg instead of running it anyway.
func TestGoTestPkgsUnitLegOfPkgLuks2FollowsTheSelection(t *testing.T) {
	stdout, stderr := runMake(t, environ([]string{"GO_TEST_PKGS"}, nil),
		"--no-print-directory", "-n", "test-unit", "GO_TEST_PKGS="+goTestPkgsSelection)
	if !strings.Contains(stdout, "GO_TEST_PKGS does not name pkg/luks2") {
		t.Errorf("make -n test-unit with a selection has no skip of the pkg/luks2 leg:\n%s%s", stdout, stderr)
	}
	if !strings.Contains(stdout, "grep -vx 'github.com/jeremyhahn/go-luks2/pkg/luks2'") {
		t.Errorf("make -n test-unit no longer filters pkg/luks2 out of the rest leg:\n%s%s", stdout, stderr)
	}
}

// GO_LINT_PKGS is the CI template's lint selection (ci-template v1.86.0): set,
// golangci-lint reads only those packages, whatever GO_TEST_PKGS names; unset,
// lint follows GO_TEST_PKGS, as the cases above hold.
func TestGoLintPkgsNamesTheLintSelection(t *testing.T) {
	const other = "./internal/kdf"
	stdout, stderr := runMake(t, environ([]string{"GO_TEST_PKGS", "GO_LINT_PKGS"}, nil),
		"--no-print-directory", "-n", "lint", "GO_BUILD_TAGS=integration",
		"GO_LINT_PKGS="+goTestPkgsSelection, "GO_TEST_PKGS="+other)
	runs := 0
	for _, line := range strings.Split(stdout, "\n") {
		if !strings.Contains(line, "$LINTER run ") {
			continue
		}
		runs++
		if strings.Contains(line, "./...") || strings.Contains(line, other) {
			t.Errorf("make -n lint with GO_LINT_PKGS set names other packages: %q", line)
		}
		// The untagged pass reads the selection's packages that go list finds
		// untagged Go files in (TestLintScopedSelectionSkipsTagOnlyPackages).
		if !strings.Contains(line, "--build-tags") {
			if !strings.Contains(line, " $UNTAGGED") || !strings.Contains(stdout, " list -e -f ") ||
				!strings.Contains(stdout, " "+goTestPkgsSelection+")") {
				t.Errorf("make -n lint: the untagged pass does not read the selection's untagged packages: %q", line)
			}
			continue
		}
		if !strings.Contains(line, " "+goTestPkgsSelection) {
			t.Errorf("make -n lint does not name the GO_LINT_PKGS selection %q: %q", goTestPkgsSelection, line)
		}
	}
	if runs == 0 {
		t.Fatalf("make -n lint shows no golangci-lint run:\n%s%s", stdout, stderr)
	}
}
