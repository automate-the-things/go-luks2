// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package makefile

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const shellcheckPinPath = "/src/build/docker/devcontainer/tool-pins.env"

// shellcheckStep is the Dockerfile RUN that installs shellcheck, without the
// RUN keyword: the script the image build hands to sh.
func shellcheckStep(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "build/docker/devcontainer/Dockerfile")) // #nosec G304 -- the repository's own Dockerfile
	if err != nil {
		t.Fatalf("reading the devcontainer Dockerfile: %v", err)
	}
	_, tools, ok := strings.Cut(string(data), "FROM base AS tools")
	if !ok {
		t.Fatal("the Dockerfile has no tools stage")
	}
	tools, _, _ = strings.Cut(tools, "FROM base AS toolchain")
	for _, block := range strings.Split(tools, "\nRUN ")[1:] {
		step, _, _ := strings.Cut(block, "\n\n")
		if strings.Contains(step, "koalaman/shellcheck") {
			return step
		}
	}
	t.Fatal("the tools stage does not install shellcheck from the upstream release")
	return ""
}

// shellcheckRun is one run of the install step with stand-ins for uname, curl
// and tar; sha256sum is the real one.
type shellcheckRun struct {
	arch       string // what uname -m prints
	pinned     string // the archive content both pins are the checksum of
	served     string // the archive content curl writes
	curlStatus string
}

// do runs the step and returns its output, the curl and tar calls, whether
// shellcheck was installed, and the step's error.
func (r shellcheckRun) do(t *testing.T) (out, calls string, installed bool, err error) {
	t.Helper()
	dir := t.TempDir()
	bin, tools, tmp := filepath.Join(dir, "bin"), filepath.Join(dir, "tools"), filepath.Join(dir, "tmp")
	for _, d := range []string{bin, tmp} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	log, pins := filepath.Join(dir, "calls.log"), filepath.Join(dir, "pins.env")
	for name, script := range map[string]string{
		"uname": "echo " + r.arch + "\n",
		"curl": `echo "curl $*" >> "` + log + `"
[ "` + r.curlStatus + `" = 0 ] || exit ` + r.curlStatus + `
while [ "$1" != --output ]; do shift; done
printf '%s' '` + r.served + `' > "${2:?}"
`,
		"tar": `echo "tar $*" >> "` + log + `"
while [ "$1" != -C ]; do shift; done
mkdir -p "${2:?}/shellcheck-v9.9.9"
echo binary > "${2:?}/shellcheck-v9.9.9/shellcheck"
`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script), 0o700); err != nil { // #nosec G306 -- an executable test fixture under t.TempDir()
			t.Fatal(err)
		}
	}
	pinned := sum([]byte(r.pinned))
	if err := os.WriteFile(pins, []byte("SHELLCHECK_VERSION=v9.9.9\nSHELLCHECK_SHA256_LINUX_AMD64="+pinned+
		"\nSHELLCHECK_SHA256_LINUX_ARM64="+pinned+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	step := shellcheckStep(t)
	for _, path := range []string{shellcheckPinPath, "/opt/tools/bin"} {
		if !strings.Contains(step, path) {
			t.Fatalf("the shellcheck step does not name %s", path)
		}
	}
	step = strings.NewReplacer(shellcheckPinPath, pins, "/opt/tools/bin", tools).Replace(step)
	cmd := exec.Command("sh", "-c", step) // #nosec G204 -- the repository's own Dockerfile step
	cmd.Env = environ(nil, map[string]string{
		"PATH":   bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"TMPDIR": tmp,
	})
	b, err := cmd.CombinedOutput()
	if data, readErr := os.ReadFile(log); readErr == nil { // #nosec G304 -- a path under t.TempDir()
		calls = string(data)
	}
	_, statErr := os.Stat(filepath.Join(tools, "shellcheck"))
	return string(b), calls, statErr == nil, err
}

// An archive that matches its pin is installed, for each architecture, from
// the upstream release and over TLS only.
func TestShellcheckStepInstallsAnArchiveThatMatchesItsPin(t *testing.T) {
	for _, arch := range []string{"x86_64", "aarch64"} {
		out, calls, installed, err := shellcheckRun{arch: arch, pinned: "good", served: "good", curlStatus: "0"}.do(t)
		if err != nil || !installed {
			t.Errorf("%s: installed = %v, err = %v:\n%s", arch, installed, err, out)
		}
		for _, want := range []string{
			"--proto =https", "--tlsv1.2", "--fail",
			"https://github.com/koalaman/shellcheck/releases/download/v9.9.9/shellcheck-v9.9.9.linux." + arch + ".tar.xz",
		} {
			if !strings.Contains(calls, want) {
				t.Errorf("%s: the download lacks %q:\n%s", arch, want, calls)
			}
		}
	}
}

// A wrong checksum, an architecture with no pin and a failed download each
// fail the build, with nothing unpacked and nothing installed.
func TestShellcheckStepFailsClosed(t *testing.T) {
	for name, r := range map[string]shellcheckRun{
		"wrong checksum":       {arch: "x86_64", pinned: "good", served: "bad", curlStatus: "0"},
		"unknown architecture": {arch: "riscv64", pinned: "good", served: "good", curlStatus: "0"},
		"failed download":      {arch: "x86_64", pinned: "good", served: "good", curlStatus: "22"},
	} {
		t.Run(name, func(t *testing.T) {
			out, calls, installed, err := r.do(t)
			if err == nil {
				t.Errorf("the step passed:\n%s", out)
			}
			if strings.Contains(calls, "tar ") {
				t.Errorf("the archive was unpacked:\n%s", calls)
			}
			if installed {
				t.Error("shellcheck was installed")
			}
		})
	}
}

// The pin file carries one release version and one full checksum per
// architecture, and the two differ.
func TestShellcheckPinsAreFullHashes(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "build/docker/devcontainer/tool-pins.env")) // #nosec G304 -- the repository's own tool pin file
	if err != nil {
		t.Fatalf("reading tool-pins.env: %v", err)
	}
	if !regexp.MustCompile(`(?m)^SHELLCHECK_VERSION=v\d+\.\d+\.\d+$`).Match(data) {
		t.Error("tool-pins.env carries no SHELLCHECK_VERSION=vX.Y.Z pin")
	}
	seen := map[string]bool{}
	for _, name := range []string{"SHELLCHECK_SHA256_LINUX_AMD64", "SHELLCHECK_SHA256_LINUX_ARM64"} {
		m := regexp.MustCompile(`(?m)^` + name + `=([0-9a-f]{64})$`).FindSubmatch(data)
		if m == nil {
			t.Errorf("tool-pins.env carries no %s of 64 lower-case hex digits", name)
			continue
		}
		if seen[string(m[1])] {
			t.Errorf("%s repeats another architecture's checksum", name)
		}
		seen[string(m[1])] = true
	}
}

// The distribution's shellcheck is older than the pin, so no stage installs
// it, and the toolchain stage proves which version it carries.
func TestToolchainTakesShellcheckFromThePinOnly(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "build/docker/devcontainer/Dockerfile")) // #nosec G304 -- the repository's own Dockerfile
	if err != nil {
		t.Fatalf("reading the devcontainer Dockerfile: %v", err)
	}
	for _, install := range regexp.MustCompile(`apt-get install [^;]*;`).FindAllString(string(data), -1) {
		if strings.Contains(install, "shellcheck") {
			t.Errorf("the Dockerfile installs the distribution's shellcheck:\n%s", install)
		}
	}
	_, checks, ok := strings.Cut(toolchainStage(t), "COPY --from=tools /opt/tools/bin/ /usr/local/bin/")
	if !ok {
		t.Fatal("the toolchain stage does not copy the tools stage's binaries")
	}
	for _, want := range []string{
		`command -v shellcheck >/dev/null ||`,
		`shellcheck --version | grep -Fqx "version: ${SHELLCHECK_VERSION#v}" ||`,
	} {
		if !strings.Contains(checks, want) {
			t.Errorf("the toolchain stage does not check %q", want)
		}
	}
}
