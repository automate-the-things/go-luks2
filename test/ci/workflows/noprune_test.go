package workflows

import (
	"bytes"
	"errors"
	"io/fs"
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
	// The files under scripts/ and build/ are walked on disk, so the check also
	// runs in a published tree with no .git. Build output that a make target
	// writes there (gitignored, e.g. the build/docker-run binary) is not a CI
	// job path: a file that is not text is skipped (see isBinary).
	for _, dir := range []string{"scripts", "build"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type().IsRegular() {
				files = append(files, p)
			}
			return nil
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("walking %s: %v", dir, err)
		}
	}
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- a path inside this repository
		if err != nil {
			t.Fatalf("reading %s: %v", f, err)
		}
		if isBinary(b) {
			continue
		}
		for i, line := range strings.Split(string(b), "\n") {
			if namesPrune(line) {
				t.Errorf("%s:%d runs or names a prune; remove only what the job created, by name: %s",
					rel(t, f), i+1, strings.TrimSpace(line))
			}
		}
	}
}

// isBinary reports whether b is not text, by git's own test: a NUL byte in
// the first 8000 bytes.
func isBinary(b []byte) bool {
	if len(b) > 8000 {
		b = b[:8000]
	}
	return bytes.IndexByte(b, 0) >= 0
}

func TestPruneWordSkipsOnlyBinaryFiles(t *testing.T) {
	if isBinary([]byte("docker image prune -f\n")) {
		t.Error("a text file is treated as binary")
	}
	if !isBinary([]byte("\x7fELF\x00prune")) {
		t.Error("a file with a NUL byte is not treated as binary")
	}
	late := append(bytes.Repeat([]byte("a"), 8000), 0)
	if isBinary(late) {
		t.Error("a NUL byte past the first 8000 bytes makes the file binary")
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
