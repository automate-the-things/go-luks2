// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package makefile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// sbomVars are the variables `make sbom` reads from its environment.
var sbomVars = []string{"SBOM_VERSION", "SBOM_DIR", "SBOM_BINARIES"}

// sbomComponent is what these tests read of a CycloneDX component.
type sbomComponent struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Hashes  []struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	} `json:"hashes"`
}

// sbomDocument is what these tests read of a CycloneDX document.
type sbomDocument struct {
	SpecVersion string `json:"specVersion"`
	Metadata    struct {
		Component sbomComponent `json:"component"`
	} `json:"metadata"`
	Components []sbomComponent `json:"components"`
}

// versions returns the version of each component by name.
func (d sbomDocument) versions() map[string]string {
	out := map[string]string{}
	for _, c := range d.Components {
		out[c.Name] = c.Version
	}
	return out
}

// goOutput runs the go subcommand at the repository root. -mod=readonly
// overrides a -mod=mod in GOFLAGS, under which listing the module graph adds
// lines to go.sum.
func goOutput(t *testing.T, env []string, subcommand string, args ...string) string {
	t.Helper()
	args = append([]string{subcommand, "-mod=readonly"}, args...)
	cmd := exec.Command(resolveGo(t), args...) // #nosec G204 -- go is resolved as the Makefile resolves it; arguments are test-built
	cmd.Dir = repoRoot(t)
	cmd.Env = env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return string(out)
}

// readSBOM returns the raw and the decoded document at path.
func readSBOM(t *testing.T, path string) ([]byte, sbomDocument) {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- a file this test had make write
	if err != nil {
		t.Fatalf("reading the SBOM: %v", err)
	}
	var doc sbomDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decoding %s: %v", path, err)
	}
	if doc.SpecVersion != "1.6" {
		t.Errorf("%s: specVersion %q, want 1.6", path, doc.SpecVersion)
	}
	return data, doc
}

func TestSBOMTargetWritesOneFilePerArtifact(t *testing.T) {
	const tag = "v1.2.3-alpha"
	dir := t.TempDir()
	env := environ(sbomVars, nil)
	var binaries []string
	for _, arch := range []string{"amd64", "arm64"} {
		binary := filepath.Join(dir, "luks-"+tag+"-linux-"+arch)
		goOutput(t, environ(nil, map[string]string{"GOOS": "linux", "GOARCH": arch}),
			"build", "-trimpath", "-ldflags=-s -w -X main.version="+tag, "-o", binary, "./cmd/luks2")
		binaries = append(binaries, binary)
	}
	sbom := func(out string) {
		runMake(t, env, "--no-print-directory", "sbom",
			"SBOM_VERSION="+tag, "SBOM_DIR="+out, "SBOM_BINARIES="+strings.Join(binaries, " "))
	}
	first, second := filepath.Join(dir, "first"), filepath.Join(dir, "second")
	sbom(first)
	sbom(second)

	moduleFile := "luks-" + tag + "-module.cdx.json"
	want := []string{moduleFile}
	for _, b := range binaries {
		want = append(want, filepath.Base(b)+".cdx.json")
	}
	slices.Sort(want)
	entries, err := os.ReadDir(first)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if !slices.Equal(got, want) {
		t.Fatalf("make sbom wrote %v, want %v", got, want)
	}
	for _, name := range want {
		a, _ := readSBOM(t, filepath.Join(first, name))
		b, _ := readSBOM(t, filepath.Join(second, name))
		if !bytes.Equal(a, b) {
			t.Errorf("%s differs between two runs", name)
		}
	}

	const sys = "golang.org/x/sys"
	sysVersion := strings.TrimSpace(goOutput(t, env, "list", "-m", "-f", "{{.Version}}", sys))
	for _, binary := range binaries {
		data, err := os.ReadFile(binary) // #nosec G304 -- a binary this test built
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		_, doc := readSBOM(t, filepath.Join(first, filepath.Base(binary)+".cdx.json"))
		subject := doc.Metadata.Component
		if len(subject.Hashes) != 1 || subject.Hashes[0].Content != hex.EncodeToString(sum[:]) {
			t.Errorf("subject hashes %v, want the SHA-256 of %s", subject.Hashes, binary)
		}
		if got := doc.versions()[sys]; sysVersion == "" || got != sysVersion {
			t.Errorf("%s: %s at %q, want go.mod's %q", filepath.Base(binary), sys, got, sysVersion)
		}
	}

	_, doc := readSBOM(t, filepath.Join(first, moduleFile))
	versions := doc.versions()
	modules := strings.Split(strings.TrimSpace(goOutput(t, env, "list", "-m", "all")), "\n")
	if len(modules) < 2 {
		t.Fatalf("go list -m all prints no dependency: %v", modules)
	}
	for _, line := range modules {
		f := strings.Fields(line)
		if len(f) == 1 {
			if s := doc.Metadata.Component; s.Name != f[0] || s.Version != tag {
				t.Errorf("module SBOM is of %s at %s, want %s at %s", s.Name, s.Version, f[0], tag)
			}
			continue
		}
		if got := versions[f[0]]; got != f[1] {
			t.Errorf("module SBOM has %s at %q, want %s", f[0], got, f[1])
		}
	}
	if got, want := len(doc.Components), len(modules)-1; got != want {
		t.Errorf("module SBOM has %d components, want %d", got, want)
	}
}

// TestSBOMTargetLeavesTheModuleFilesUnchanged: under -mod=mod the go command
// may write go.mod and go.sum, and `go list -m all` does. The target must not,
// even then.
func TestSBOMTargetLeavesTheModuleFilesUnchanged(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("finding the test executable: %v", err)
	}
	read := func() map[string]string {
		files := map[string]string{}
		for _, name := range []string{"go.mod", "go.sum"} {
			data, err := os.ReadFile(filepath.Join(repoRoot(t), name)) // #nosec G304 -- a fixed file of this repository
			if err != nil {
				t.Fatal(err)
			}
			files[name] = string(data)
		}
		return files
	}
	before := read()
	runMake(t, environ(sbomVars, map[string]string{"GOFLAGS": "-mod=mod -buildvcs=false"}), "--no-print-directory", "sbom",
		"SBOM_VERSION=v1.2.3", "SBOM_DIR="+t.TempDir(), "SBOM_BINARIES="+self)
	for name, after := range read() {
		if after != before[name] {
			t.Errorf("make sbom changed %s", name)
		}
	}
}

func TestSBOMTargetRequiresAVersion(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	stdout, stderr, err := runMakeErr(t, environ(sbomVars, nil), "--no-print-directory", "sbom", "SBOM_DIR="+out)
	if err == nil {
		t.Errorf("make sbom without SBOM_VERSION succeeded:\n%s", stdout)
	}
	if !strings.Contains(stderr, "usage: make sbom SBOM_VERSION=<tag>") {
		t.Errorf("make sbom without SBOM_VERSION does not say how to call it:\n%s", stderr)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("make sbom without SBOM_VERSION made %s (stat: %v)", out, err)
	}
}
