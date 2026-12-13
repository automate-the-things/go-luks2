package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// checksumsFile is the checksum list release.yml attaches to a release.
const checksumsFile = "checksums.txt"

// releaseProgram is the name the linux/amd64 release binary runs under: a
// link in a scratch directory, the process's working directory.
const releaseProgram = "./luks2"

// releaseArches are the linux architectures release.yml builds and publishes.
var releaseArches = []string{"amd64", "arm64"}

// releaseBinary is the name release.yml gives the binary of tag for arch.
func releaseBinary(tag, arch string) string {
	return "luks-" + tag + "-linux-" + arch
}

// checkAssets checks the release assets in dir for tag: every line of
// checksums.txt against the files in dir, every published binary listed, and
// the linux/amd64 binary's version naming the tag. It returns every failure.
func (c checker) checkAssets(dir, tag string) []error {
	var failures []error
	if problems, err := verifyChecksums(dir, tag); err != nil {
		failures = append(failures, &StepError{Step: "release assets " + checksumsFile, Output: strings.Join(problems, "\n"), Err: err})
	} else {
		fmt.Fprintf(c.stdout, "ok: %s matches the release assets\n", checksumsFile)
	}
	if c.goos != "linux" || c.goarch != "amd64" {
		fmt.Fprintf(c.stdout, "skipped: not linux/amd64 (%s/%s): %s version\n", c.goos, c.goarch, releaseBinary(tag, "amd64"))
		return failures
	}
	if err := c.checkVersion(dir, tag); err != nil {
		failures = append(failures, err)
	} else {
		fmt.Fprintf(c.stdout, "ok: %s version names %s\n", releaseBinary(tag, "amd64"), tag)
	}
	return failures
}

// verifyChecksums verifies every line of dir/checksums.txt (sha256sum
// format) against the files in dir, and that each binary release.yml
// publishes for tag is listed. It returns the problems found, one a line.
func verifyChecksums(dir, tag string) (_ []string, rerr error) {
	// Every read goes through root, so a name in checksums.txt that would
	// leave dir fails to open.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadAssets, err)
	}
	defer func() { rerr = errors.Join(rerr, root.Close()) }()
	data, err := root.ReadFile(checksumsFile)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadAssets, err)
	}
	var problems []string
	listed := map[string]bool{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		want, name, ok := parseChecksumLine(line)
		if !ok {
			problems = append(problems, fmt.Sprintf("line %d: not a sha256sum line", n))
			continue
		}
		listed[name] = true
		got, err := fileSHA256(root, name)
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s: FAILED open or read", name))
		case got != want:
			problems = append(problems, fmt.Sprintf("%s: FAILED checksum", name))
		}
	}
	for _, arch := range releaseArches {
		if name := releaseBinary(tag, arch); !listed[name] {
			problems = append(problems, fmt.Sprintf("%s: not listed in %s", name, checksumsFile))
		}
	}
	if len(problems) > 0 {
		return problems, fmt.Errorf("%w: %d problem(s)", ErrBadAssets, len(problems))
	}
	return nil, nil
}

// parseChecksumLine splits a sha256sum line, "HASH  NAME" or "HASH *NAME",
// refusing a name that is not a plain file name in the assets directory.
func parseChecksumLine(line string) (sum, name string, ok bool) {
	sum, rest, found := strings.Cut(line, " ")
	if !found || len(sum) != sha256.Size*2 {
		return "", "", false
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return "", "", false
	}
	if len(rest) < 2 || (rest[0] != ' ' && rest[0] != '*') {
		return "", "", false
	}
	name = rest[1:]
	if name != filepath.Base(name) || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return "", "", false
	}
	return strings.ToLower(sum), name, true
}

// fileSHA256 is the hex SHA-256 of the file at name.
func fileSHA256(root *os.Root, name string) (_ string, rerr error) {
	f, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer func() { rerr = errors.Join(rerr, f.Close()) }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkVersion runs the linux/amd64 binary's version subcommand and fails
// unless its output names tag.
func (c checker) checkVersion(dir, tag string) (rerr error) {
	bin, err := filepath.Abs(filepath.Join(dir, releaseBinary(tag, "amd64")))
	if err != nil {
		return &StepError{Step: "release binary version", Err: err}
	}
	// The binary runs as releaseProgram from a scratch directory that links
	// that name to it, so the program a process starts is always a constant.
	run, err := os.MkdirTemp(c.tmp, "consumercheck-bin-*")
	if err != nil {
		return &StepError{Step: "release binary version", Err: err}
	}
	defer func() {
		if err := os.RemoveAll(run); err != nil && rerr == nil {
			rerr = &StepError{Step: "release binary version", Err: err}
		}
	}()
	if err := os.Symlink(bin, filepath.Join(run, releaseProgram)); err != nil {
		return &StepError{Step: "release binary version", Err: err}
	}
	out, err := c.exec(run, true, releaseProgram, "version")
	if err != nil {
		return &StepError{Step: "release binary version", Output: tail(string(out), tailLines), Err: err}
	}
	if !strings.Contains(string(out), tag) {
		return &StepError{
			Step:   "release binary version",
			Output: tail(string(out), tailLines),
			Err:    fmt.Errorf("%w: the binary does not report %s", ErrBadAssets, tag),
		}
	}
	return nil
}
