// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

// Command sbomgen writes the CycloneDX 1.6 JSON SBOM of one artifact for
// `make sbom`.
//
//	go run ./test/tools/sbomgen -version tag -binary file [-o file]
//	go run ./test/tools/sbomgen -version tag -module dir [-o file]
//
// With -binary the subject is the file, with its SHA-256. The components come
// from the build information the go command left in it: the main module, every
// module linked in and the standard library. With -module the subject is the
// module in dir, and the components are the other modules `go list -m all`
// prints.
//
// FAIL-CLOSED: without a version, for a file with no build information, for a
// binary of another module and when two binaries in SBOM_BINARIES have one name
// it writes nothing and fails.
//
// The output holds no timestamp, and its serial number is derived from the
// content: the same input gives the same bytes.
package main

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// modulePath is the module whose binaries the command accepts.
const modulePath = "github.com/jeremyhahn/go-luks2"

// stdName is the name of the standard library's component.
const stdName = "std"

// develVersion is the version the go command records for a main module it
// knows no version of.
const develVersion = "(devel)"

// binariesEnv is the variable `make sbom` lists its binaries in. The command
// runs once per binary, and only this list tells it of the others.
const binariesEnv = "SBOM_BINARIES"

// module is what the SBOM takes from a module `go list -m -json` prints.
type module struct {
	Path     string
	Version  string
	Main     bool
	Indirect bool
	Replace  *module
}

// goCommand runs the go command with args in dir and returns its standard
// output.
type goCommand func(dir string, args ...string) ([]byte, error)

func main() {
	os.Exit(cli(os.Args[1:], os.Stdout, os.Stderr, runGo))
}

// cli writes the SBOM and returns the process exit status.
func cli(args []string, stdout, stderr io.Writer, goCmd goCommand) int {
	if err := run(args, stdout, goCmd); err != nil {
		fmt.Fprintln(stderr, "FAIL:", err)
		return 1
	}
	return 0
}

func run(args []string, stdout io.Writer, goCmd goCommand) error {
	flags := flag.NewFlagSet("sbomgen", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	version := flags.String("version", "", "release tag the SBOM is for")
	binary := flags.String("binary", "", "binary to describe")
	dir := flags.String("module", "", "root directory of the module to describe")
	out := flags.String("o", "", "output file; standard output when empty")
	if err := flags.Parse(args); err != nil {
		return &UsageError{Msg: err.Error()}
	}
	if flags.NArg() != 0 {
		return &UsageError{Msg: "unexpected argument " + flags.Arg(0)}
	}
	if (*binary == "") == (*dir == "") {
		return &UsageError{Msg: "give one of -binary and -module"}
	}
	if *version == "" {
		return ErrNoVersion
	}

	var doc bom
	var err error
	if *binary != "" {
		if err := checkNames(os.Getenv(binariesEnv)); err != nil {
			return err
		}
		doc, err = binaryBOM(*binary, *version)
	} else {
		doc, err = moduleBOM(*dir, *version, goCmd)
	}
	if err != nil {
		return err
	}
	data, err := doc.encode()
	if err != nil {
		return fmt.Errorf("encoding the SBOM: %w", err)
	}
	if *out == "" {
		_, err = stdout.Write(data)
	} else {
		err = os.WriteFile(*out, data, 0o644) // #nosec G306 -- an SBOM is published
	}
	if err != nil {
		return fmt.Errorf("writing the SBOM: %w", err)
	}
	return nil
}

// checkNames refuses a list of binaries in which two files have one base name:
// their SBOMs would have one file name too. The list is split and its patterns
// are matched as the shell does for `make sbom`.
func checkNames(list string) error {
	seen := map[string]string{}
	for _, word := range strings.Fields(list) {
		paths, err := filepath.Glob(word)
		if err != nil || len(paths) == 0 {
			paths = []string{word}
		}
		for _, path := range paths {
			path = filepath.Clean(path)
			name := filepath.Base(path)
			if first, ok := seen[name]; ok && first != path {
				return fmt.Errorf("%w: %s and %s", ErrSameName, first, path)
			}
			seen[name] = path
		}
	}
	return nil
}

// binaryBOM describes the binary at path, released as version.
func binaryBOM(path, version string) (bom, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the binary the caller asks to describe
	if err != nil {
		return bom{}, fmt.Errorf("reading the binary: %w", err)
	}
	info, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return bom{}, fmt.Errorf("%s: %w: %w", path, ErrNoBuildInfo, err)
	}
	if info.Main.Path != modulePath {
		return bom{}, fmt.Errorf("%s: %w: main module %q, want %q", path, ErrOtherModule, info.Main.Path, modulePath)
	}

	built := info.Main.Version
	if built == "" || built == develVersion {
		built = version
	}
	components := []component{goComponent(info.Main.Path, built), stdComponent(info.GoVersion)}
	for _, dep := range info.Deps {
		m := module{Path: dep.Path, Version: dep.Version}
		if dep.Replace != nil {
			m.Replace = &module{Path: dep.Replace.Path, Version: dep.Replace.Version}
		}
		components = append(components, m.component())
	}
	// Every module is linked into the file. Which module needs which is not
	// in the build information.
	refs := make([]string, 0, len(components))
	for _, c := range components {
		refs = append(refs, c.BOMRef)
	}

	name := filepath.Base(path)
	sum := sha256.Sum256(data)
	subject := component{
		Type:    typeApplication,
		BOMRef:  name + "@" + version,
		Name:    name,
		Version: version,
		Hashes:  []hash{{Alg: algSHA256, Content: hex.EncodeToString(sum[:])}},
	}
	return newBOM(subject, components, refs), nil
}

// moduleBOM describes the module in dir, released as version.
func moduleBOM(dir, version string, goCmd goCommand) (bom, error) {
	out, err := goCmd(dir, "list", "-mod=readonly", "-m", "-json", "all")
	if err != nil {
		return bom{}, fmt.Errorf("listing the modules: %w", err)
	}
	var subject component
	var direct []string
	components := []component{}
	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		var m module
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return bom{}, fmt.Errorf("reading the module list: %w", err)
		}
		if m.Main {
			if subject.Name != "" {
				return bom{}, fmt.Errorf("%w: main modules %s and %s", ErrModuleList, subject.Name, m.Path)
			}
			subject = goComponent(m.Path, version)
			continue
		}
		c := m.component()
		components = append(components, c)
		if !m.Indirect {
			direct = append(direct, c.BOMRef)
		}
	}
	if subject.Name == "" {
		return bom{}, fmt.Errorf("%w: no main module", ErrModuleList)
	}
	return newBOM(subject, components, direct), nil
}

// component returns the component of the source m is built from: the
// replacement when it is a module, and m without a version when it is a
// directory, whose content no version names.
func (m module) component() component {
	switch {
	case m.Replace == nil:
		return goComponent(m.Path, m.Version)
	case m.Replace.Version == "":
		return goComponent(m.Path, "")
	default:
		return goComponent(m.Replace.Path, m.Replace.Version)
	}
}

// stdComponent returns the component of the standard library of the Go
// release goVersion, such as "go1.27.5". Its package URL carries the bare
// number. Experiments listed after a space are no part of the version.
func stdComponent(goVersion string) component {
	release, _, _ := strings.Cut(goVersion, " ")
	c := goComponent(stdName, release)
	c.PURL = packageURL(stdName, strings.TrimPrefix(release, "go"))
	c.BOMRef = c.PURL
	return c
}

// runGo is the real go command.
func runGo(dir string, args ...string) ([]byte, error) {
	cmd := exec.Command("go", args...) // #nosec G204 -- constant arguments
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}
