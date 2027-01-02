// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

const (
	apiFile    = apiDir + "/luks2.tsv"
	tokenFile  = "pkg/luks2/testdata/tokens/systemd-recovery.json"
	volumeFile = "pkg/luks2/testdata/releases/v1.0.0.img.gz.b64"
	exitFile   = cliDir + "/exit-status.golden"
	textFile   = cliDir + "/text-info-pbkdf2.golden"
)

// surfaces is a small tree with one file of each kind of surface.
func surfaces() map[string]string {
	return map[string]string{
		apiFile: "fields\tParams{Type,Hash}\tkdf.go\n" +
			"func\tOpen\tvolume.go\n" +
			"ifacemethods\tProvider{Token}\tprovider.go\n" +
			"sig\t(*Volume).Close func() error\tvolume.go\n" +
			"sig\tOpen func(string) error\tvolume.go\n",
		cliListing: "# a comment\n" +
			"global\thelp\t-h\n" +
			"verb\topen\n" +
			"flag\topen\t--slot\tint\t-1\n" +
			"exit\t4\tluks2.ErrNotLUKS2\n",
		exitFile:   "isluks luks2\t0\n",
		textFile:   "Version: 2\n",
		tokenFile:  `{"type":"systemd-recovery"}`,
		volumeFile: "aW1hZ2U=\n",
	}
}

func tree(files map[string]string) fstest.MapFS {
	out := fstest.MapFS{}
	for name, data := range files {
		out[name] = &fstest.MapFile{Data: []byte(data)}
	}
	return out
}

// checkAfter records surfaces as release 1.0.0, freezes them, applies edit to
// the files in the tree, as recording them again would, and runs the check.
func checkAfter(t *testing.T, edit func(files map[string]string)) error {
	t.Helper()
	files := surfaces()
	rec, err := Collect(tree(files))
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	rec.Release = "1.0.0"
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	files[releasedFile] = string(data)
	files[breaksFile] = `{"frozen": true, "breaks": [], "released": []}`
	edit(files)
	_, err = Check(tree(files))
	return err
}

// replace is an edit that replaces old with repl in the file at name.
func replace(t *testing.T, name, old, repl string) func(map[string]string) {
	t.Helper()
	return func(files map[string]string) {
		if !strings.Contains(files[name], old) {
			t.Fatalf("%s does not hold %q", name, old)
		}
		files[name] = strings.Replace(files[name], old, repl, 1)
	}
}

func remove(name string) func(map[string]string) {
	return func(files map[string]string) { delete(files, name) }
}

// wantBreak fails unless err is a break whose lines are exactly want.
func wantBreak(t *testing.T, err error, want ...string) {
	t.Helper()
	if !errors.Is(err, ErrBroken) {
		t.Fatalf("got %v, want ErrBroken", err)
	}
	if got := strings.Split(err.Error(), "\n  ")[1:]; !slices.Equal(got, want) {
		t.Errorf("got changes\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestCompareRemovedExportFailsWhenFrozen(t *testing.T) {
	err := checkAfter(t, replace(t, apiFile, "func\tOpen\tvolume.go\n", ""))
	wantBreak(t, err, apiFile+": removed: func Open")

	err = checkAfter(t, replace(t, apiFile, "Close func() error", "Close func()"))
	wantBreak(t, err, apiFile+": changed: sig (*Volume).Close func() error => sig (*Volume).Close func()")

	err = checkAfter(t, replace(t, apiFile, "{Type,Hash}", "{Hash,Type}"))
	wantBreak(t, err, apiFile+": changed: fields Params{Type,Hash} => fields Params{Hash,Type}")

	err = checkAfter(t, func(files map[string]string) {
		delete(files, apiFile)
		files[apiDir+"/other.tsv"] = surfaces()[apiFile]
	})
	wantBreak(t, err,
		apiFile+": removed: fields Params{Type,Hash}",
		apiFile+": removed: func Open",
		apiFile+": removed: ifacemethods Provider{Token}",
		apiFile+": removed: sig (*Volume).Close func() error",
		apiFile+": removed: sig Open func(string) error")
}

func TestCompareRemovedFlagFailsWhenFrozen(t *testing.T) {
	err := checkAfter(t, replace(t, cliListing, "flag\topen\t--slot\tint\t-1\n", ""))
	wantBreak(t, err, cliListing+": removed: flag open --slot int -1")

	err = checkAfter(t, replace(t, cliListing, "int\t-1", "int\t0"))
	wantBreak(t, err, cliListing+": changed: flag open --slot int -1 => flag open --slot int 0")

	err = checkAfter(t, replace(t, cliListing, "exit\t4", "exit\t5"))
	wantBreak(t, err, cliListing+": changed: exit 4 luks2.ErrNotLUKS2 => exit 5 luks2.ErrNotLUKS2")

	err = checkAfter(t, replace(t, cliListing, "help\t-h", "help\t--help"))
	wantBreak(t, err, cliListing+": changed: global help -h => global help --help")
}

// sumOf is the SHA-256 Collect records for a golden that holds data.
func sumOf(t *testing.T, data string) string {
	t.Helper()
	files := surfaces()
	files[tokenFile] = data
	rec, err := Collect(tree(files))
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	return rec.Goldens[tokenFile]
}

func TestCompareRewrittenTokenGoldenFailsWhenFrozen(t *testing.T) {
	for _, name := range []string{tokenFile, exitFile} {
		was := surfaces()[name]
		err := checkAfter(t, replace(t, name, was, "other"))
		wantBreak(t, err, name+": rewritten: sha256 "+sumOf(t, was)+" => "+sumOf(t, "other"))

		wantBreak(t, checkAfter(t, remove(name)), name+": removed")
	}
}

func TestCompareRewrittenReleaseVolumeFailsWhenFrozen(t *testing.T) {
	was := surfaces()[volumeFile]
	err := checkAfter(t, replace(t, volumeFile, was, "other"))
	wantBreak(t, err, volumeFile+": rewritten: sha256 "+sumOf(t, was)+" => "+sumOf(t, "other"))

	wantBreak(t, checkAfter(t, remove(volumeFile)), volumeFile+": removed")
}

func TestCompareAddedLinePasses(t *testing.T) {
	err := checkAfter(t, func(files map[string]string) {
		files[apiFile] += "func\tNew\tvolume.go\n"
		files[cliListing] += "verb\tnew\n"
		files[apiDir+"/new.tsv"] = "func\tNew\tnew.go\n"
		files[cliDir+"/new.golden"] = "1\n"
		files["pkg/new/testdata/tokens/new.json"] = "{}"
		files["pkg/luks2/testdata/releases/v1.1.0.json"] = "{}"
	})
	if err != nil {
		t.Errorf("added lines and files: %v", err)
	}

	if err := checkAfter(t, replace(t, apiFile, "func\tOpen\tvolume.go", "func\tOpen\topen.go")); err != nil {
		t.Errorf("a declaration moved to another file: %v", err)
	}
}

func TestCompareAddedStructFieldPasses(t *testing.T) {
	for _, fields := range []string{"{Type,Hash,Memory}", "{Type,Memory,Hash}"} {
		if err := checkAfter(t, replace(t, apiFile, "{Type,Hash}", fields)); err != nil {
			t.Errorf("%s: %v", fields, err)
		}
	}
}

func TestCompareAddedInterfaceMethodFails(t *testing.T) {
	err := checkAfter(t, replace(t, apiFile, "Provider{Token}", "Provider{Passphrase,Token}"))
	wantBreak(t, err, apiFile+": changed: ifacemethods Provider{Token} => ifacemethods Provider{Passphrase,Token}")
}

func TestCompareTextForPeopleIsNotCompared(t *testing.T) {
	if err := checkAfter(t, replace(t, textFile, "Version", "LUKS version")); err != nil {
		t.Errorf("rewritten text for people: %v", err)
	}
	if err := checkAfter(t, remove(textFile)); err != nil {
		t.Errorf("removed text for people: %v", err)
	}
}

func TestCompareNothingBeforeTheFreeze(t *testing.T) {
	files := map[string]string{breaksFile: `{"frozen": false, "breaks": [], "released": []}`}
	release, err := Check(tree(files))
	if err != nil || release != "" {
		t.Errorf("not frozen: got %q, %v, want nothing compared", release, err)
	}
}

func TestCompareMissingRecordFailsWhenFrozen(t *testing.T) {
	if err := checkAfter(t, remove(releasedFile)); !errors.Is(err, ErrNoRecord) {
		t.Errorf("no record: got %v, want ErrNoRecord", err)
	}
	if err := checkAfter(t, remove(breaksFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no list of approved breaks: got %v, want fs.ErrNotExist", err)
	}
	zeros := strings.Repeat("0", 64)
	for name, bad := range map[string]struct{ file, data string }{
		"empty record":       {releasedFile, `{}`},
		"record not JSON":    {releasedFile, `release`},
		"golden not a list":  {releasedFile, `{"goldens": {}}`},
		"golden no digest":   {releasedFile, `{"goldens": ["abcd  pkg/a"]}`},
		"golden twice":       {releasedFile, `{"goldens": ["` + zeros + `  pkg/a", "` + zeros + `  pkg/a"]}`},
		"no switch":          {breaksFile, `{"breaks": []}`},
		"misspelled member":  {breaksFile, `{"frozen": true, "break": []}`},
		"two values":         {breaksFile, `{"frozen": true} {"frozen": false}`},
		"short API line":     {apiFile, "func\tOpen\n"},
		"short command line": {cliListing, "verb\n"},
	} {
		err := checkAfter(t, func(files map[string]string) { files[bad.file] = bad.data })
		if !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: got %v, want ErrMalformed", name, err)
		}
	}
	err := checkAfter(t, func(files map[string]string) {
		maps.DeleteFunc(files, func(name, _ string) bool { return strings.HasPrefix(name, pkgDir+"/") })
	})
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no packages: got %v, want fs.ErrNotExist", err)
	}
}

// moduleRoot is the root of this module's tree.
const moduleRoot = "../../.."

// TestCompareEverySurfaceFileIsCovered holds the directories of this tree to
// the comparison: every file the other guards keep is compared, except the
// text for people.
func TestCompareEverySurfaceFileIsCovered(t *testing.T) {
	rec, err := Collect(os.DirFS(moduleRoot))
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	for _, pattern := range []string{
		"test/tools/apidump/surface/*",
		"internal/cli/testdata/surface/*",
		"pkg/*/testdata/tokens/*",
		"pkg/*/testdata/releases/*",
	} {
		files, err := filepath.Glob(filepath.Join(moduleRoot, filepath.FromSlash(pattern)))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %d files, %v", pattern, len(files), err)
		}
		for _, file := range files {
			rel, err := filepath.Rel(moduleRoot, file)
			if err != nil {
				t.Fatal(err)
			}
			name := filepath.ToSlash(rel)
			covered := len(rec.Listings[name]) > 0 || rec.Goldens[name] != ""
			text := strings.HasPrefix(filepath.Base(file), "text-")
			if covered == text {
				t.Errorf("%s: compared %v, want %v", name, covered, !text)
			}
		}
	}
}

// TestCompareRecordOfTheTreeIsComplete reads the committed record as a frozen
// tree would. It does not compare it with the listings, which may change until
// the freeze.
func TestCompareRecordOfTheTreeIsComplete(t *testing.T) {
	root := os.DirFS(moduleRoot)
	var rec Record
	if err := readJSON(root, releasedFile, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Release == "" {
		t.Error("the record names no release")
	}
	for name := range rec.Listings {
		if classify(name) != listing {
			t.Errorf("%s is recorded as a listing and is none", name)
		}
	}
	for name := range rec.Goldens {
		if classify(name) != golden {
			t.Errorf("%s is recorded as a golden and is none", name)
		}
	}
	if len(rec.Listings) == 0 || len(rec.Goldens) == 0 {
		t.Errorf("the record holds %d listings and %d goldens", len(rec.Listings), len(rec.Goldens))
	}
}

func TestSubject(t *testing.T) {
	for line, want := range map[string]string{
		"sig\t(*Pair[K]).Get func() K":   "sig\t(*Pair[K]).Get",
		"sig\tMap[T any] func(T)":        "sig\tMap",
		"field\tParams.Type KDFType":     "field\tParams.Type",
		"fields\tParams{Type,Hash}":      "fields\tParams",
		"type\tParams":                   "type\tParams",
		"constval\tSize untyped int = 5": "constval\tSize",
	} {
		if got := subject(apiFile, line); got != want {
			t.Errorf("subject(%q) = %q, want %q", line, got, want)
		}
	}
	if gainsFields("fields\tA{}", "fields\tB{}") || !gainsFields("fields\tA{}", "fields\tA{X}") {
		t.Error("gainsFields does not hold a struct with no exported field to its own line")
	}
}

func TestRunExitStatus(t *testing.T) {
	write := func(frozen string, token string) string {
		dir := t.TempDir()
		files := surfaces()
		rec, err := Collect(tree(files))
		if err != nil {
			t.Fatal(err)
		}
		rec.Release = "1.0.0"
		data, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		files[releasedFile] = string(data)
		files[breaksFile] = `{"frozen": ` + frozen + `}`
		files[tokenFile] = token
		for name, data := range files {
			file := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	same := surfaces()[tokenFile]
	for name, tc := range map[string]struct {
		args   []string
		status int
		want   string
	}{
		"not frozen":   {[]string{write("false", "other")}, 0, "nothing compared"},
		"frozen":       {[]string{write("true", same)}, 0, "holds what 1.0.0 had"},
		"broken":       {[]string{write("true", "other")}, 1, tokenFile + ": rewritten"},
		"no tree":      {[]string{t.TempDir()}, 1, breaksFile},
		"two operands": {[]string{"a", "b"}, 2, "usage"},
	} {
		var out bytes.Buffer
		if got := run(tc.args, &out, &out); got != tc.status || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%s: exit %d, output %q; want exit %d and %q", name, got, out.String(), tc.status, tc.want)
		}
	}
	t.Chdir(moduleRoot)
	var out bytes.Buffer
	if got := run(nil, &out, &out); got != 0 {
		t.Errorf("this tree: exit %d: %s", got, out.String())
	}
}
