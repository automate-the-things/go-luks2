// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

// Command licencecheck is the license gate of `make lint-gates` and `make
// ci`: it fails when a resolved dependency carries a license that is not on
// the allowlist in docs.
//
//	go run ./test/tools/licencecheck [-dir module] [-allowlist file]
//
// The checked modules are those `go list -m all` prints, less the main
// module, whose source the go command accepts here: a source hash in go.sum,
// or a replacement by a directory. A module in the graph by name only has no
// source hash, so nothing builds from it; it is printed as not fetched and
// does not fail.
//
// Every root file named LICEN[CS]E*, COPYING* or UNLICENSE* is
// classified, and every license found in it must be on the allowlist or
// admitted by an exception. A notice counts as the license it names.
//
// FAIL-CLOSED: a module with no license file, a file with less than
// minCoverage percent recognized text, and source that is neither in the
// module cache nor fetchable each fail the check. So do a malformed allowlist
// line and an exception that matches no checked module and license. With the
// modules cached it needs no network.
//
// Every module is checked before the command exits 1. An allowlist, go.sum or
// module list it cannot read ends it at once.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/google/licensecheck"
)

// minCoverage is the least percentage of a license file's words the
// classifier must recognize.
const minCoverage = 75

// allowlistName is the allowlist's file name in docs. It is written in two
// parts because the spelling linter takes only the American form as one word.
const allowlistName = "licen" + "ce-allowlist"

// noID stands for the license id where none was recognized.
const noID = "none"

// licenceName matches the names of license files, in either spelling.
var licenceName = regexp.MustCompile(`^(LICEN[CS]E|COPYING|UNLICENSE)`)

// module is what the check reads of a module `go list -m -json` prints.
type module struct {
	Path    string
	Version string
	Dir     string
	Main    bool
	Replace *module
}

// source returns the module the go command takes the source from.
func (m module) source() module {
	if m.Replace != nil {
		return *m.Replace
	}
	return m
}

// goCommand runs the go command with args in dir and returns its standard
// output.
type goCommand func(dir string, args ...string) ([]byte, error)

func main() {
	os.Exit(cli(os.Args[1:], os.Stdout, os.Stderr, runGo))
}

// cli runs the check and returns the process exit status.
func cli(args []string, stdout, stderr io.Writer, goCmd goCommand) int {
	if err := run(args, stdout, goCmd); err != nil {
		fmt.Fprintln(stderr, "FAIL:", err)
		return 1
	}
	return 0
}

func run(args []string, stdout io.Writer, goCmd goCommand) error {
	flags := flag.NewFlagSet("licencecheck", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", ".", "root directory of the module to check")
	allow := flags.String("allowlist", filepath.Join("docs", allowlistName), "license allowlist")
	if err := flags.Parse(args); err != nil {
		return &UsageError{Msg: err.Error()}
	}
	if flags.NArg() != 0 {
		return &UsageError{Msg: "unexpected argument " + flags.Arg(0)}
	}

	data, err := os.ReadFile(*allow)
	if err != nil {
		return fmt.Errorf("reading the allowlist: %w", err)
	}
	list, err := parseAllowlist(*allow, data)
	if err != nil {
		return err
	}
	hashes, err := sourceHashes(filepath.Join(*dir, "go.sum"))
	if err != nil {
		return err
	}
	modules, err := listModules(*dir, goCmd)
	if err != nil {
		return err
	}

	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "MODULE\tVERSION\tLICENSE\tSTATUS")
	var failed []error
	for _, m := range modules {
		if m.Main {
			continue
		}
		src := m.source()
		if src.Version != "" && !hashes[src.Path+" "+src.Version] {
			fmt.Fprintf(tw, "%s\t%s\t-\tnot fetched, not checked\n", m.Path, m.Version)
			continue
		}
		ids, errs := checkModule(*dir, m, list, goCmd)
		status := "ok"
		if len(errs) > 0 {
			status = "FAIL"
			failed = append(failed, errs...)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", m.Path, m.Version, joinIDs(ids), status)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	return errors.Join(append(failed, list.stale()...)...)
}

// sourceHashes returns the "module version" pairs go.sum holds a source hash
// for. A line for a go.mod file alone is no source hash. A module without
// dependencies has no go.sum.
func sourceHashes(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- go.sum of the module under check
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("reading go.sum: %w", err)
	}
	hashes := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && !strings.HasSuffix(f[1], "/go.mod") {
			hashes[f[0]+" "+f[1]] = true
		}
	}
	return hashes, nil
}

// listModules returns every module of the build list of the module in dir.
func listModules(dir string, goCmd goCommand) ([]module, error) {
	out, err := goCmd(dir, "list", "-mod=readonly", "-m", "-json", "all")
	if err != nil {
		return nil, fmt.Errorf("listing the modules: %w", err)
	}
	var modules []module
	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		var m module
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading the module list: %w", err)
		}
		modules = append(modules, m)
	}
	if len(modules) == 0 {
		return nil, errors.New("the go command listed no module")
	}
	return modules, nil
}

// checkModule classifies the license files of m. It returns the ids found and
// one error for each reason m fails. Errors and the exception lookup use m's
// own path, not that of a replacement: it is the name `go list -m all` and the
// import statements give the module, and a replacement may be only a directory.
func checkModule(dir string, m module, list *allowlist, goCmd goCommand) (ids []string, errs []error) {
	fail := func(id, detail string, err error) {
		errs = append(errs, &ModuleError{Module: m.Path, Version: m.Version, ID: id, Detail: detail, Err: err})
	}
	root, err := sourceDir(dir, m, goCmd)
	if err != nil {
		fail(noID, err.Error(), ErrSourceMissing)
		return nil, errs
	}
	files, err := licenceFiles(root)
	if err != nil {
		fail(noID, err.Error(), ErrSourceMissing)
		return nil, errs
	}
	if len(files) == 0 {
		fail(noID, "", ErrNoLicenceFile)
		return nil, errs
	}
	for _, name := range files {
		text, err := os.ReadFile(filepath.Join(root, name)) // #nosec G304 -- a license file of a module of this build
		if err != nil {
			fail(noID, err.Error(), ErrSourceMissing)
			continue
		}
		found, percent := classify(text)
		if percent < minCoverage {
			fail(joinIDs(found), fmt.Sprintf("%s: %.1f%% recognized, want %d%%", name, percent, minCoverage), ErrLowCoverage)
		}
		for _, id := range found {
			if !list.allows(m.Path, id) {
				fail(id, name, ErrLicenceNotAllowed)
			}
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids, errs
}

// sourceDir returns the directory of the source m is built from, fetching it
// when the module cache does not hold it. For a replaced module that is the
// replacement: `go mod download` does not apply a replacement to the
// path@version it is given, so the replacement's own is passed. A replacement
// without a version is a directory, relative to dir unless it is absolute.
func sourceDir(dir string, m module, goCmd goCommand) (string, error) {
	if m.Dir != "" {
		return m.Dir, nil
	}
	src := m.source()
	if m.Replace != nil && src.Version == "" {
		if filepath.IsAbs(src.Path) {
			return src.Path, nil
		}
		return filepath.Join(dir, src.Path), nil
	}
	out, err := goCmd(dir, "mod", "download", "-json", src.Path+"@"+src.Version)
	if err != nil {
		return "", err
	}
	var got module
	if err := json.Unmarshal(out, &got); err != nil {
		return "", fmt.Errorf("reading the download result: %w", err)
	}
	if got.Dir == "" {
		return "", errors.New("the go command names no source directory")
	}
	return got.Dir, nil
}

// licenceFiles returns the names of the license files in root, sorted.
func licenceFiles(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if licenceName.MatchString(e.Name()) && !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// classify returns the SPDX id of every license in text, each once and in
// order, and the percentage of the text the classifier recognizes.
func classify(text []byte) (ids []string, percent float64) {
	cov := licensecheck.Scan(text)
	for _, m := range cov.Match {
		if !slices.Contains(ids, m.ID) {
			ids = append(ids, m.ID)
		}
	}
	return ids, cov.Percent
}

// joinIDs formats license ids for a person to read.
func joinIDs(ids []string) string {
	if len(ids) == 0 {
		return noID
	}
	return strings.Join(ids, ", ")
}

// runGo is the real go command.
func runGo(dir string, args ...string) ([]byte, error) {
	// The only variable argument is a module path and version of this
	// module's own graph, not untrusted input.
	cmd := exec.Command("go", args...) // #nosec G204 -- module path from this module's graph
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		// `go mod download -json` reports its error in the JSON.
		detail := strings.TrimSpace(stderr.String() + "\n" + stdout.String())
		return nil, fmt.Errorf("go %s: %w: %s", strings.Join(args, " "), err, detail)
	}
	return stdout.Bytes(), nil
}
