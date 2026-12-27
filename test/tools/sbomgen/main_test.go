// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

const testVersion = "v1.2.3-alpha"

// graph is a `go list -m -json all` stream: the main module, a direct and an
// indirect module, one replaced by a module and one by a directory.
const graph = `{"Path":"example.com/main","Main":true}
{"Path":"example.com/direct","Version":"v1.0.0"}
{"Path":"example.com/Indirect/v2","Version":"v2.0.0+incompatible","Indirect":true}
{"Path":"example.com/old","Version":"v1.1.0","Replace":{"Path":"example.com/fork","Version":"v1.1.1"}}
{"Path":"example.com/local","Version":"v0.1.0","Replace":{"Path":"../local"}}
`

// fakeGo answers every go command with out and err.
func fakeGo(out string, err error) goCommand {
	return func(string, ...string) ([]byte, error) { return []byte(out), err }
}

// generate runs the command and returns the raw and the decoded document. A
// field the encoder's types do not know fails the test.
func generate(t *testing.T, goCmd goCommand, args ...string) ([]byte, bom) {
	t.Helper()
	var out bytes.Buffer
	if err := run(append([]string{"-version", testVersion}, args...), &out, goCmd); err != nil {
		t.Fatalf("run %v: %v", args, err)
	}
	var doc bom
	dec := json.NewDecoder(bytes.NewReader(out.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decoding the SBOM: %v\n%s", err, out.String())
	}
	return out.Bytes(), doc
}

// executable returns the path of the running test binary, a binary of this
// module.
func executable(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatalf("finding the test executable: %v", err)
	}
	return path
}

// find returns the component called name.
func find(t *testing.T, doc bom, name string) component {
	t.Helper()
	i := slices.IndexFunc(doc.Components, func(c component) bool { return c.Name == name })
	if i < 0 {
		t.Fatalf("no component %s in %+v", name, doc.Components)
	}
	return doc.Components[i]
}

func TestBinarySBOMListsEveryModuleInTheBuildInfo(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok || len(info.Deps) == 0 {
		t.Fatalf("the test executable reports no module: %+v", info)
	}
	_, doc := generate(t, nil, "-binary", executable(t))

	for _, dep := range info.Deps {
		if got := find(t, doc, dep.Path); got.Version != dep.Version {
			t.Errorf("%s at %s, want %s", dep.Path, got.Version, dep.Version)
		}
	}
	// A build that records no version of the main module is of the release
	// the caller names.
	want := info.Main.Version
	if want == "" || want == develVersion {
		want = testVersion
	}
	if got := find(t, doc, modulePath); got.Version != want {
		t.Errorf("main module at %s, want %s", got.Version, want)
	}
	release, _, _ := strings.Cut(info.GoVersion, " ")
	if got := find(t, doc, stdName); got.Version != release {
		t.Errorf("standard library at %s, want %s", got.Version, release)
	}
	if got, want := len(doc.Components), len(info.Deps)+2; got != want {
		t.Errorf("%d components, want %d", got, want)
	}
	if got := len(doc.Dependencies[0].DependsOn); got != len(doc.Components) {
		t.Errorf("the binary depends on %d components, want all %d", got, len(doc.Components))
	}
}

func TestBinarySBOMSubjectIsTheFile(t *testing.T) {
	path := executable(t)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the test executable: %v", err)
	}
	sum := sha256.Sum256(data)
	_, doc := generate(t, nil, "-binary", path)

	got := doc.Metadata.Component
	if got.Name != filepath.Base(path) || got.Version != testVersion || got.Type != typeApplication {
		t.Errorf("subject %+v, want application %s at %s", got, filepath.Base(path), testVersion)
	}
	want := []hash{{Alg: "SHA-256", Content: hex.EncodeToString(sum[:])}}
	if !slices.Equal(got.Hashes, want) {
		t.Errorf("subject hashes %v, want %v", got.Hashes, want)
	}
}

// refuse runs the command into a file and requires the error want and no
// file.
func refuse(t *testing.T, want error, goCmd goCommand, args ...string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out.cdx.json")
	err := run(append(args, "-o", out), io.Discard, goCmd)
	if !errors.Is(err, want) {
		t.Errorf("run %v: error %v, want %v", args, err, want)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("run %v left an output file (stat: %v)", args, err)
	}
}

func TestBinarySBOMRefusesAFileWithoutBuildInfo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	refuse(t, ErrNoBuildInfo, nil, "-version", testVersion, "-binary", path)
}

func TestBinarySBOMRefusesAnotherModulesBinary(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"go.mod":  "module example.com/other\n\ngo 1.27\n",
		"main.go": "package main\n\nfunc main() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := runGo(dir, "build", "-o", "other", "."); err != nil {
		t.Fatalf("building the other module: %v", err)
	}
	refuse(t, ErrOtherModule, nil, "-version", testVersion, "-binary", filepath.Join(dir, "other"))
}

// `make sbom` names an SBOM after its binary alone, so two binaries of one
// name would share a file, and the second SBOM would replace the first.
func TestBinarySBOMRefusesTwoBinariesOfOneName(t *testing.T) {
	path := executable(t)
	dir := t.TempDir()
	var same []string
	for _, arch := range []string{"amd64", "arm64"} {
		file := filepath.Join(dir, arch, "luks")
		if err := os.Mkdir(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		same = append(same, file)
	}
	for name, list := range map[string]string{
		"listed":           path + " " + strings.Join(same, "\n"),
		"matched by globs": path + " " + filepath.Join(dir, "*", "luks"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(binariesEnv, list)
			// The first binary is fine itself: the list is refused before its
			// SBOM is written.
			refuse(t, ErrSameName, nil, "-version", testVersion, "-binary", path)

			err := run([]string{"-version", testVersion, "-binary", path}, io.Discard, nil)
			for _, file := range same {
				if err == nil || !strings.Contains(err.Error(), file) {
					t.Errorf("error %v does not name %s", err, file)
				}
			}
		})
	}
}

func TestBinarySBOMAcceptsBinariesOfDifferentNames(t *testing.T) {
	path := executable(t)
	for name, list := range map[string]string{
		"none":           "",
		"release names":  "luks-v1.2.3-linux-amd64 luks-v1.2.3-linux-arm64",
		"one file twice": path + "  " + path,
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(binariesEnv, list)
			generate(t, nil, "-binary", path)
		})
	}
}

func TestModuleSBOMListsEveryGraphModule(t *testing.T) {
	_, doc := generate(t, fakeGo(graph, nil), "-module", ".")

	subject := goComponent("example.com/main", testVersion)
	if got := doc.Metadata.Component; got.BOMRef != subject.BOMRef || got.Type != typeLibrary {
		t.Errorf("subject %+v, want %+v", got, subject)
	}
	var got []string
	for _, c := range doc.Components {
		got = append(got, c.Name+" "+c.Version+" "+c.PURL)
	}
	want := []string{
		"example.com/direct v1.0.0 pkg:golang/example.com/direct@v1.0.0",
		"example.com/fork v1.1.1 pkg:golang/example.com/fork@v1.1.1",
		"example.com/Indirect/v2 v2.0.0+incompatible pkg:golang/example.com/indirect/v2@v2.0.0%2Bincompatible",
		"example.com/local  pkg:golang/example.com/local",
	}
	if !slices.Equal(got, want) {
		t.Errorf("components:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	direct := []string{
		"pkg:golang/example.com/direct@v1.0.0",
		"pkg:golang/example.com/fork@v1.1.1",
		"pkg:golang/example.com/local",
	}
	if got := doc.Dependencies[0].DependsOn; !slices.Equal(got, direct) {
		t.Errorf("direct dependencies %v, want %v", got, direct)
	}
}

// TestModuleSBOMOfAModuleWithoutDependencies: components stays an array, which
// the format requires of it.
func TestModuleSBOMOfAModuleWithoutDependencies(t *testing.T) {
	raw, _ := generate(t, fakeGo(`{"Path":"example.com/main","Main":true}`, nil), "-module", ".")
	if !bytes.Contains(raw, []byte(`"components": []`)) {
		t.Errorf("no empty components array in:\n%s", raw)
	}
}

func TestModuleSBOMRefusesAnUnusableModuleList(t *testing.T) {
	args := []string{"-version", testVersion, "-module", "."}
	failed := errors.New("go command failed")
	refuse(t, failed, fakeGo("", failed), args...)
	refuse(t, ErrModuleList, fakeGo("", nil), args...)
	refuse(t, ErrModuleList, fakeGo(`{"Path":"a.example/a","Main":true}{"Path":"a.example/b","Main":true}`, nil), args...)
	refuse(t, io.ErrUnexpectedEOF, fakeGo(`{"Path":`, nil), args...)
}

// TestSBOMCarriesTheCycloneDXEnvelope checks the rules the CycloneDX 1.6 JSON
// schema sets for the fields the documents carry.
func TestSBOMCarriesTheCycloneDXEnvelope(t *testing.T) {
	serial := regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	sum := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for name, args := range map[string][]string{
		"binary": {"-binary", executable(t)},
		"module": {"-module", "."},
	} {
		t.Run(name, func(t *testing.T) {
			raw, doc := generate(t, fakeGo(graph, nil), args...)
			if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" || doc.Version != 1 {
				t.Errorf("envelope %q %q version %d, want CycloneDX 1.6 version 1", doc.BOMFormat, doc.SpecVersion, doc.Version)
			}
			if !serial.MatchString(doc.SerialNumber) {
				t.Errorf("serial number %q does not match %s", doc.SerialNumber, serial)
			}
			if bytes.Contains(raw, []byte("timestamp")) {
				t.Error("the SBOM carries a timestamp")
			}
			refs := map[string]bool{}
			for _, c := range append([]component{doc.Metadata.Component}, doc.Components...) {
				if c.Name == "" || (c.Type != "application" && c.Type != "library") {
					t.Errorf("component %+v lacks a name or a known type", c)
				}
				if c.BOMRef == "" || refs[c.BOMRef] {
					t.Errorf("bom-ref %q is empty or not unique", c.BOMRef)
				}
				refs[c.BOMRef] = true
				for _, h := range c.Hashes {
					if h.Alg != "SHA-256" || !sum.MatchString(h.Content) {
						t.Errorf("malformed hash %+v", h)
					}
				}
			}
			for _, c := range doc.Components {
				if !strings.HasPrefix(c.PURL, "pkg:golang/") {
					t.Errorf("component %s has package URL %q", c.Name, c.PURL)
				}
			}
			if len(doc.Dependencies) != 1 || doc.Dependencies[0].Ref != doc.Metadata.Component.BOMRef {
				t.Fatalf("dependencies %+v do not start at the subject", doc.Dependencies)
			}
			for _, ref := range doc.Dependencies[0].DependsOn {
				if !refs[ref] {
					t.Errorf("dependency on %q, which is no component", ref)
				}
			}
		})
	}
}

func TestSBOMIsDeterministic(t *testing.T) {
	first, doc := generate(t, nil, "-binary", executable(t))
	second, _ := generate(t, nil, "-binary", executable(t))
	if !bytes.Equal(first, second) {
		t.Error("two runs over one binary differ")
	}

	lines := strings.SplitAfter(strings.TrimSuffix(graph, "\n"), "\n")
	slices.Reverse(lines)
	module, moduleDoc := generate(t, fakeGo(graph, nil), "-module", ".")
	reversed, _ := generate(t, fakeGo(strings.Join(lines, ""), nil), "-module", ".")
	if !bytes.Equal(module, reversed) {
		t.Error("the order of the module list changes the SBOM")
	}
	if doc.SerialNumber == moduleDoc.SerialNumber {
		t.Errorf("two documents share the serial number %s", doc.SerialNumber)
	}
}

func TestStandardLibraryVersionLeavesOutExperiments(t *testing.T) {
	got := stdComponent("go1.27.5 X:synctest")
	if got.Version != "go1.27.5" || got.PURL != "pkg:golang/std@1.27.5" || got.BOMRef != got.PURL {
		t.Errorf("standard library component %+v", got)
	}
}

func TestMissingVersionIsRefused(t *testing.T) {
	refuse(t, ErrNoVersion, nil, "-binary", executable(t))
	refuse(t, ErrNoVersion, fakeGo(graph, nil), "-version", "", "-module", ".")
}

func TestUnknownArgumentsAreRefused(t *testing.T) {
	for _, args := range [][]string{
		{"-version", testVersion},
		{"-version", testVersion, "-binary", "a", "-module", "b"},
		{"-version", testVersion, "-binary", "a", "b"},
		{"-unknown"},
	} {
		var usage *UsageError
		if err := run(args, io.Discard, nil); !errors.As(err, &usage) {
			t.Errorf("run %v: error %v, want a usage error", args, err)
		} else if !strings.HasPrefix(usage.Error(), "usage: sbomgen") {
			t.Errorf("usage error reads %q", usage)
		}
	}
}

// TestRealGoCommand runs the command as main does, over this module.
func TestRealGoCommand(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	out := filepath.Join(t.TempDir(), "module.cdx.json")
	var stderr bytes.Buffer
	if code := cli([]string{"-version", testVersion, "-module", root, "-o", out}, io.Discard, &stderr, runGo); code != 0 {
		t.Fatalf("exit status %d: %s", code, stderr.String())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var doc bom
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Metadata.Component.Name != modulePath {
		t.Errorf("subject %s, want %s", doc.Metadata.Component.Name, modulePath)
	}
	find(t, doc, "github.com/google/uuid")

	missing := filepath.Join(t.TempDir(), "none")
	for _, args := range [][]string{
		{"-version", testVersion, "-module", t.TempDir()},
		{"-version", testVersion, "-binary", missing},
		{"-version", testVersion, "-module", root, "-o", filepath.Join(missing, "out")},
	} {
		stderr.Reset()
		if code := cli(args, io.Discard, &stderr, runGo); code != 1 || !strings.HasPrefix(stderr.String(), "FAIL: ") {
			t.Errorf("cli %v: exit status %d, stderr %q; want 1 and a FAIL line", args, code, stderr.String())
		}
	}
}
