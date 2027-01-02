// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package makefile

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var (
	apiDumpArg  = regexp.MustCompile(`apidump dump (\S+)`)
	apiDumpLoop = regexp.MustCompile(`for p in ([^;]*);`)
)

// apiDumpTargets expands the packages the api-dump recipe hands to the dump
// tool, from the recipe as make -n prints it.
func apiDumpTargets(t *testing.T, recipe string) []string {
	t.Helper()
	var loopNames []string
	if m := apiDumpLoop.FindStringSubmatch(recipe); m != nil {
		loopNames = strings.Fields(m[1])
	}
	var targets []string
	for _, m := range apiDumpArg.FindAllStringSubmatch(recipe, -1) {
		arg := m[1]
		if !strings.Contains(arg, "$p") {
			targets = append(targets, arg)
			continue
		}
		if len(loopNames) == 0 {
			t.Fatalf("api-dump recipe uses $p outside a for loop:\n%s", recipe)
		}
		for _, n := range loopNames {
			targets = append(targets, strings.ReplaceAll(arg, "$p", n))
		}
	}
	return targets
}

func TestAPIDumpNamesOnlyLibraryPackages(t *testing.T) {
	recipe, _ := runMake(t, environ(inheritedMakeVars, nil), "-n", "api-dump")
	targets := apiDumpTargets(t, recipe)
	if len(targets) == 0 {
		t.Fatalf("api-dump recipe dumps nothing:\n%s", recipe)
	}

	root := repoRoot(t)
	dirs, err := filepath.Glob(filepath.Join(root, "pkg", "*"))
	if err != nil {
		t.Fatalf("glob pkg/: %v", err)
	}
	var want []string
	for _, d := range dirs {
		if fi, serr := os.Stat(d); serr == nil && fi.IsDir() {
			want = append(want, "./pkg/"+filepath.Base(d))
		}
	}
	got := append([]string(nil), targets...)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("api-dump dumps %v, want every pkg/ package %v", got, want)
	}

	// The dump tool refuses a package with no exported API, so a main
	// package in the recipe makes the target fail.
	args := append([]string{"list", "-f", "{{.ImportPath}} {{.Name}}"}, targets...)
	cmd := exec.Command(resolveGo(t), args...) // #nosec G204 -- go is resolved as the Makefile resolves it; arguments come from the recipe
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %v: %v", targets, err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[1] == "main" {
			t.Errorf("api-dump recipe names the main package %s", f[0])
		}
	}
}

func TestAPIDumpHelpNamesOnlyWhatItPrints(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "Makefile")) // #nosec G304 -- path built from the repository root
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "api-dump:") {
			continue
		}
		_, help, ok := strings.Cut(line, "##")
		if !ok {
			t.Fatalf("api-dump has no help text: %q", line)
		}
		if strings.Contains(help, "cmd/") {
			t.Errorf("api-dump help names a command it does not print: %q", help)
		}
		return
	}
	t.Fatal("Makefile has no api-dump target")
}

// TestAPIDiffRunsTheReleaseComparison wants the comparison with the last
// release as the last step of api-diff: it holds the listings and goldens the
// steps before it hold the code to.
func TestAPIDiffRunsTheReleaseComparison(t *testing.T) {
	recipe, _ := runMake(t, environ(inheritedMakeVars, nil), "-n", "api-diff")
	lines := strings.Split(strings.TrimSpace(recipe), "\n")
	last := lines[len(lines)-1]
	if !strings.HasSuffix(strings.TrimSpace(last), " run ./test/tools/surfacecompat") {
		t.Errorf("api-diff ends with %q, want the run of ./test/tools/surfacecompat:\n%s", last, recipe)
	}
}
