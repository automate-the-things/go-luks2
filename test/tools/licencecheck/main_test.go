// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	depPath    = "example.com/dep"
	depVersion = "v1.2.3"
	// realAllowlist is the allowlist the gate reads.
	realAllowlist = "../../../docs/" + allowlistName
)

// text returns the named file of testdata.
func text(t *testing.T, name ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{"testdata"}, name...)...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// write writes a file and returns its path.
func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// source writes files into a new module directory and returns it.
func source(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		write(t, dir, name, content)
	}
	return dir
}

// fixture is a module graph the check runs over with a stand-in go command.
type fixture struct {
	modules []module
	// hashed are the "module version" pairs go.sum has a source hash for.
	hashed []string
	// exceptions are lines added to the real allowlist.
	exceptions []string
	// download answers `go mod download`; nil fails the test.
	download goCommand
	listErr  error
	listOut  string
}

// oneDep is a graph of the main module and one hashed dependency.
func oneDep(dir string) fixture {
	return fixture{
		modules: []module{{Path: "example.com/main", Main: true}, {Path: depPath, Version: depVersion, Dir: dir}},
		hashed:  []string{depPath + " " + depVersion},
	}
}

func (f fixture) run(t *testing.T) (string, error) {
	t.Helper()
	dir := t.TempDir()
	var sum strings.Builder
	for _, m := range f.modules {
		if !m.Main {
			sum.WriteString(m.Path + " " + m.Version + "/go.mod h1:x=\n")
		}
	}
	for _, h := range f.hashed {
		sum.WriteString(h + " h1:x=\n")
	}
	write(t, dir, "go.sum", sum.String())
	base, err := os.ReadFile(realAllowlist)
	if err != nil {
		t.Fatal(err)
	}
	list := write(t, dir, "allowlist", string(base)+strings.Join(f.exceptions, "\n")+"\n")

	goCmd := func(dir string, args ...string) ([]byte, error) {
		if args[0] == "mod" {
			if f.download == nil {
				t.Fatalf("unexpected go %v", args)
			}
			return f.download(dir, args...)
		}
		if f.listErr != nil || f.listOut != "" {
			return []byte(f.listOut), f.listErr
		}
		var out bytes.Buffer
		for _, m := range f.modules {
			if err := json.NewEncoder(&out).Encode(m); err != nil {
				t.Fatal(err)
			}
		}
		return out.Bytes(), nil
	}
	var stdout bytes.Buffer
	err = run([]string{"-dir", dir, "-allowlist", list}, &stdout, goCmd)
	return stdout.String(), err
}

// wantFailure checks that err is want and names every part.
func wantFailure(t *testing.T, err, want error, parts ...string) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Errorf("error does not name %q: %v", p, err)
		}
	}
}

func TestYAMLv3LicenceFilePasses(t *testing.T) {
	yaml := text(t, "yaml.v3", "LICENSE")
	ids, percent := classify([]byte(yaml))
	if !slices.Equal(ids, []string{"MIT", "Apache-2.0"}) {
		t.Errorf("ids = %v, want MIT and Apache-2.0", ids)
	}
	if percent < minCoverage {
		t.Errorf("coverage = %.1f%%, want at least %d%%", percent, minCoverage)
	}
	if out, err := oneDep(source(t, map[string]string{"LICENSE": yaml})).run(t); err != nil {
		t.Errorf("run failed: %v\n%s", err, out)
	}
}

func TestAllowedLicencesPass(t *testing.T) {
	british := strings.Replace("LICENSE.txt", "S", "C", 1)
	for _, id := range []string{"MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC", "MPL-2.0"} {
		for _, name := range []string{"LICENSE", british, "COPYING", "UNLICENSE"} {
			t.Run(id+"/"+name, func(t *testing.T) {
				out, err := oneDep(source(t, map[string]string{name: text(t, "texts", id+".txt")})).run(t)
				if err != nil {
					t.Fatalf("run failed: %v", err)
				}
				if !strings.Contains(out, id) || !strings.Contains(out, "ok") {
					t.Errorf("output does not report %s as ok:\n%s", id, out)
				}
			})
		}
	}
}

func TestLicenceOffTheListFails(t *testing.T) {
	out, err := oneDep(source(t, map[string]string{"LICENSE": text(t, "texts", "GPL-3.0.txt")})).run(t)
	wantFailure(t, err, ErrLicenceNotAllowed, depPath, depVersion, "GPL-3.0")
	var m *ModuleError
	if !errors.As(err, &m) || m.Module != depPath || m.Version != depVersion || m.ID != "GPL-3.0" {
		t.Errorf("error = %#v, want a ModuleError naming the module, version and id", m)
	}
	if !strings.Contains(out, "FAIL") {
		t.Errorf("output does not mark the module:\n%s", out)
	}
}

func TestFileWithTwoLicencesNeedsBothAllowed(t *testing.T) {
	mit, isc, gpl := text(t, "texts", "MIT.txt"), text(t, "texts", "ISC.txt"), text(t, "texts", "GPL-3.0.txt")
	if _, err := oneDep(source(t, map[string]string{"LICENSE": mit + "\n" + isc})).run(t); err != nil {
		t.Errorf("two allowed licenses in one file fail: %v", err)
	}
	_, err := oneDep(source(t, map[string]string{"LICENSE": mit + "\n" + gpl})).run(t)
	wantFailure(t, err, ErrLicenceNotAllowed, "GPL-3.0")
	_, err = oneDep(source(t, map[string]string{"LICENSE": mit, "COPYING": gpl})).run(t)
	wantFailure(t, err, ErrLicenceNotAllowed, "GPL-3.0", "COPYING")
}

func TestProseBelowCoverageFails(t *testing.T) {
	prose := strings.Repeat("The quick brown fox jumps over the lazy dog near the river bank. ", 30)
	_, err := oneDep(source(t, map[string]string{"LICENSE": text(t, "texts", "MIT.txt") + "\n" + prose})).run(t)
	wantFailure(t, err, ErrLowCoverage, depPath, depVersion, "MIT")
	if errors.Is(err, ErrLicenceNotAllowed) {
		t.Errorf("MIT is reported as off the list: %v", err)
	}
	_, err = oneDep(source(t, map[string]string{"LICENSE": prose})).run(t)
	wantFailure(t, err, ErrLowCoverage, noID)
}

func TestModuleWithoutALicenceFileFails(t *testing.T) {
	dir := source(t, map[string]string{"README.md": text(t, "texts", "MIT.txt")})
	if err := os.Mkdir(filepath.Join(dir, "LICENSES"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := oneDep(dir).run(t)
	wantFailure(t, err, ErrNoLicenceFile, depPath, depVersion, noID)
}

func TestModuleWithoutASourceHashIsReportedNotChecked(t *testing.T) {
	f := oneDep(source(t, map[string]string{"LICENSE": text(t, "texts", "GPL-3.0.txt")}))
	f.hashed = nil
	out, err := f.run(t)
	if err != nil {
		t.Fatalf("a module no source hash names fails the run: %v", err)
	}
	if !strings.Contains(out, depPath) || !strings.Contains(out, "not fetched") || strings.Contains(out, "GPL") {
		t.Errorf("output does not report the module as not fetched:\n%s", out)
	}

	// A version replacement takes its source, and so its hash, from the
	// replacing module.
	f.modules[1].Replace = &module{Path: "example.com/fork", Version: "v1.0.0"}
	f.hashed = []string{"example.com/fork v1.0.0"}
	_, err = f.run(t)
	wantFailure(t, err, ErrLicenceNotAllowed, depPath)
}

func TestSourceMissingFromTheCacheFails(t *testing.T) {
	refused := errors.New("module lookup disabled")
	for name, answer := range map[string]struct {
		out string
		err error
	}{
		"the download fails": {err: refused},
		"no JSON":            {out: "not JSON"},
		"no directory":       {out: "{}"},
	} {
		t.Run(name, func(t *testing.T) {
			f := oneDep("")
			f.download = func(string, ...string) ([]byte, error) { return []byte(answer.out), answer.err }
			_, err := f.run(t)
			wantFailure(t, err, ErrSourceMissing, depPath, depVersion)
			if answer.err != nil && !strings.Contains(err.Error(), refused.Error()) {
				t.Errorf("the go command's reason is lost: %v", err)
			}
		})
	}

	t.Run("the source directory is gone", func(t *testing.T) {
		_, err := oneDep(filepath.Join(t.TempDir(), "gone")).run(t)
		wantFailure(t, err, ErrSourceMissing, depPath)
	})
	t.Run("the license file cannot be read", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Symlink("gone", filepath.Join(dir, "LICENSE")); err != nil {
			t.Fatal(err)
		}
		_, err := oneDep(dir).run(t)
		wantFailure(t, err, ErrSourceMissing, depPath)
	})
	t.Run("the download supplies it", func(t *testing.T) {
		dir := source(t, map[string]string{"LICENSE": text(t, "texts", "MIT.txt")})
		f := oneDep("")
		var got []string
		f.download = func(_ string, args ...string) ([]byte, error) {
			got = args
			return json.Marshal(module{Path: depPath, Version: depVersion, Dir: dir})
		}
		if _, err := f.run(t); err != nil {
			t.Fatal(err)
		}
		if want := depPath + "@" + depVersion; !slices.Contains(got, want) {
			t.Errorf("go %v does not fetch %s", got, want)
		}
	})
}

// TestReplacedModuleIsReadFromItsReplacement covers a replaced module `go list`
// gives no directory for: the replacement's license counts, under the name of
// the module it replaces.
func TestReplacedModuleIsReadFromItsReplacement(t *testing.T) {
	mit := map[string]string{"LICENSE": text(t, "texts", "MIT.txt")}
	gpl := map[string]string{"LICENSE": text(t, "texts", "GPL-3.0.txt")}
	exception := depPath + " | GPL-3.0 | tests only | no other module does it | #1"

	t.Run("another module", func(t *testing.T) {
		fork := module{Path: "example.com/fork", Version: "v1.0.0"}
		graph := func(original, replacement map[string]string) fixture {
			dirs := map[string]string{
				depPath + "@" + depVersion:     source(t, original),
				fork.Path + "@" + fork.Version: source(t, replacement),
			}
			f := oneDep("")
			f.modules[1].Replace = &fork
			f.hashed = []string{fork.Path + " " + fork.Version}
			f.download = func(_ string, args ...string) ([]byte, error) {
				return json.Marshal(module{Dir: dirs[args[len(args)-1]]})
			}
			return f
		}
		if out, err := graph(gpl, mit).run(t); err != nil || !strings.Contains(out, "MIT") {
			t.Errorf("the replacement's license is not the one read: %v\n%s", err, out)
		}
		f := graph(mit, gpl)
		_, err := f.run(t)
		wantFailure(t, err, ErrLicenceNotAllowed, depPath, depVersion, "GPL-3.0")
		f.exceptions = []string{exception}
		if _, err := f.run(t); err != nil {
			t.Errorf("an exception for the replaced module does not admit it: %v", err)
		}
	})

	// No download is set, so a call of `go mod download` fails these.
	t.Run("a directory", func(t *testing.T) {
		root := t.TempDir()
		for name, files := range map[string]map[string]string{"mit": mit, "gpl": gpl} {
			if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(root, name), "LICENSE", files["LICENSE"])
		}
		// run checks a module in a directory of its own, so a relative path
		// is written from there.
		noGo := func(_ string, args ...string) ([]byte, error) {
			t.Errorf("unexpected go %v", args)
			return nil, errors.New("not called")
		}
		main := filepath.Join(root, "main")
		for _, path := range []string{filepath.Join(root, "mit"), "../mit"} {
			m := module{Path: depPath, Version: depVersion, Replace: &module{Path: path}}
			if got, err := sourceDir(main, m, noGo); err != nil || got != filepath.Join(root, "mit") {
				t.Errorf("source of a module replaced by %s = %q, %v", path, got, err)
			}
		}

		f := oneDep("")
		f.hashed = nil
		f.modules[1].Replace = &module{Path: filepath.Join(root, "mit")}
		if out, err := f.run(t); err != nil || !strings.Contains(out, "MIT") {
			t.Errorf("the directory's license is not the one read: %v\n%s", err, out)
		}
		f.modules[1].Replace = &module{Path: filepath.Join(root, "gpl")}
		_, err := f.run(t)
		wantFailure(t, err, ErrLicenceNotAllowed, depPath, depVersion, "GPL-3.0")
	})
}

func TestMainModuleIsNotChecked(t *testing.T) {
	f := fixture{modules: []module{{Path: "example.com/main", Main: true, Dir: t.TempDir()}}}
	out, err := f.run(t)
	if err != nil {
		t.Fatalf("the main module is checked: %v", err)
	}
	if strings.Contains(out, "example.com/main") {
		t.Errorf("the main module is listed:\n%s", out)
	}
}

func TestExceptionAdmitsItsModuleAndLicenceOnly(t *testing.T) {
	gpl := source(t, map[string]string{"LICENSE": text(t, "texts", "GPL-3.0.txt")})
	f := oneDep(gpl)
	f.exceptions = []string{depPath + " | GPL-3.0 | tests only | no other module does it | #1"}
	if _, err := f.run(t); err != nil {
		t.Fatalf("the exception does not admit its module and license: %v", err)
	}

	other := module{Path: "example.com/other", Version: "v0.1.0", Dir: gpl}
	f.modules = append(f.modules, other)
	f.hashed = append(f.hashed, other.Path+" "+other.Version)
	_, err := f.run(t)
	wantFailure(t, err, ErrLicenceNotAllowed, other.Path)
	if strings.Contains(err.Error(), depPath) {
		t.Errorf("the excepted module fails: %v", err)
	}

	f = oneDep(gpl)
	f.exceptions = []string{depPath + " | AGPL-3.0 | tests only | no other module does it | #1"}
	_, err = f.run(t)
	wantFailure(t, err, ErrLicenceNotAllowed, depPath, "GPL-3.0")
}

func TestExceptionMissingAFieldIsRefused(t *testing.T) {
	for _, line := range []string{
		depPath + " | GPL-3.0 | tests only | a reason",
		depPath + " | GPL-3.0 | tests only | a reason | ",
		depPath + " | GPL-3.0 |  | a reason | #1",
		depPath + " |  | tests only | a reason | #1",
		" | GPL-3.0 | tests only | a reason | #1",
		depPath + " | GPL 3 | tests only | a reason | #1",
		depPath + " | GPL-3.0 | tests only | a reason | #1 | more",
		depPath + " GPL-3.0 tests a-reason",
	} {
		f := oneDep(source(t, map[string]string{"LICENSE": text(t, "texts", "GPL-3.0.txt")}))
		f.exceptions = []string{line}
		_, err := f.run(t)
		if !errors.Is(err, ErrAllowlistSyntax) {
			t.Errorf("%q: error = %v, want %v", line, err, ErrAllowlistSyntax)
		}
	}
}

func TestStaleExceptionFails(t *testing.T) {
	mit := source(t, map[string]string{"LICENSE": text(t, "texts", "MIT.txt")})
	for _, line := range []string{
		"example.com/gone | GPL-3.0 | tests only | a reason | #1",
		depPath + " | GPL-3.0 | tests only | a reason | #1",
	} {
		f := oneDep(mit)
		f.exceptions = []string{line}
		_, err := f.run(t)
		wantFailure(t, err, ErrStaleException, line)
	}
}

func TestAllowlistOnMainParses(t *testing.T) {
	data, err := os.ReadFile(realAllowlist)
	if err != nil {
		t.Fatal(err)
	}
	list, err := parseAllowlist(realAllowlist, data)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC", "MPL-2.0"}
	for _, id := range want {
		if !list.ids[id] {
			t.Errorf("%s is not on the allowlist", id)
		}
	}
	if len(list.ids) != len(want) {
		t.Errorf("ids = %v, want %v", list.ids, want)
	}
	if len(list.exceptions) != 0 {
		t.Errorf("the allowlist holds %d exceptions, want none", len(list.exceptions))
	}
}

func TestRealGoListOverAFixtureModule(t *testing.T) {
	check := func(name string) (code int, stdout, stderr string) {
		var out, errOut bytes.Buffer
		code = cli([]string{"-dir", filepath.Join("testdata", name), "-allowlist", realAllowlist}, &out, &errOut, runGo)
		return code, out.String(), errOut.String()
	}
	if code, out, errOut := check("clean"); code != 0 || !strings.Contains(out, "example.com/clean/dep") {
		t.Errorf("clean: exit %d\n%s%s", code, out, errOut)
	}
	code, out, errOut := check("offlist")
	if code != 1 || !strings.Contains(errOut, "example.com/offlist/dep v0.1.0") || !strings.Contains(errOut, "GPL-3.0") {
		t.Errorf("offlist: exit %d\n%s%s", code, out, errOut)
	}
}

func TestRunFailsOnUnreadableInput(t *testing.T) {
	noGo := func(string, ...string) ([]byte, error) { return nil, errors.New("not called") }
	var usage *UsageError
	for _, args := range [][]string{{"-nope"}, {"extra"}} {
		if err := run(args, &bytes.Buffer{}, noGo); !errors.As(err, &usage) || !strings.Contains(err.Error(), "usage:") {
			t.Errorf("run(%v) = %v, want a usage error", args, err)
		}
	}
	if err := run([]string{"-allowlist", filepath.Join(t.TempDir(), "gone")}, &bytes.Buffer{}, noGo); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing allowlist: %v", err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "go.sum"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-dir", dir, "-allowlist", realAllowlist}, &bytes.Buffer{}, noGo); err == nil || !strings.Contains(err.Error(), "go.sum") {
		t.Errorf("an unreadable go.sum: %v", err)
	}

	failed := errors.New("go list failed")
	if _, err := (fixture{listErr: failed}).run(t); !errors.Is(err, failed) {
		t.Errorf("a failed listing: %v", err)
	}
	if _, err := (fixture{listOut: "not JSON"}).run(t); err == nil {
		t.Error("a listing that is not JSON passes")
	}
	if _, err := (fixture{}).run(t); err == nil {
		t.Error("an empty listing passes")
	}
}

func TestRunGoReportsTheCommandsOutput(t *testing.T) {
	_, err := runGo(t.TempDir(), "no-such-verb")
	if err == nil || !strings.Contains(err.Error(), "no-such-verb") || !strings.Contains(err.Error(), "unknown command") {
		t.Errorf("error = %v, want the command and its output", err)
	}
}
