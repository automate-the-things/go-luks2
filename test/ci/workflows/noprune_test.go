package workflows

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// findPrune is find's -prune primary, which skips a directory tree and
// deletes nothing.
var findPrune = regexp.MustCompile(`(^|\s)-prune\b`)

// namesPrune reports whether line contains "prune" in any spelling or case
// (docker image prune, docker-prune-itest, ITEST_PRUNE, pruned) other than
// find's -prune primary.
func namesPrune(line string) bool {
	return strings.Contains(strings.ToLower(findPrune.ReplaceAllString(line, " ")), "prune")
}

// TestNoPruneInJobPaths (#554): a prune on a shared runner host deletes
// images, containers, volumes or cache other jobs on the same daemon still
// need. No workflow, no Makefile recipe and no script a job runs may prune; a
// job removes only what it created, by name, and leaves the rest to the host.
func TestNoPruneInJobPaths(t *testing.T) {
	root := repoRoot(t)
	files := workflowFiles(t)
	files = append(files, filepath.Join(root, "Makefile"))
	for _, dir := range []string{"scripts", "build"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return filepath.SkipDir
				}
				return err
			}
			if !d.IsDir() {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walking %s: %v", dir, err)
		}
	}
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- a path inside this repository
		if err != nil {
			t.Fatalf("reading %s: %v", f, err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if namesPrune(line) {
				t.Errorf("%s:%d runs or names a prune; remove only what the job created, by name: %s",
					rel(t, f), i+1, strings.TrimSpace(line))
			}
		}
	}
}

func TestPruneWordMatchesOnlyARealPrune(t *testing.T) {
	for line, want := range map[string]bool{
		"docker image prune --all --force":           true,
		"docker system prune -af":                    true,
		"docker-prune-itest:":                        true,
		"\tfind . -prune":                            false,
		"ITEST_PRUNE := x":                           true,
		"out=$(docker builder prune)":                true,
		"Pruned images":                              true,
		"find . -name .git -prune -o -type f -print": false,
		"echo reaped":                                false,
	} {
		if got := namesPrune(line); got != want {
			t.Errorf("%q: match %v, want %v", line, got, want)
		}
	}
}
