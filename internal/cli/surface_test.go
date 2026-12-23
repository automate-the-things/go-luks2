// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/pkg/dmcrypt"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// surfaceUpdateEnv names the environment variable that makes the surface
// tests rewrite their listing and goldens instead of comparing them
// (make api-baseline sets it).
const surfaceUpdateEnv = "LUKS2_SURFACE_UPDATE"

// surfaceDir holds the CLI listing and the machine-readable output goldens.
const surfaceDir = "testdata/surface"

// exitErrorNames names every error of exitTable for the listing. A row error
// missing here fails TestCLISurface: name it when the table grows.
var exitErrorNames = map[error]string{
	luks2.ErrWrongKey:          "luks2.ErrWrongKey",
	luks2.ErrInvalidCredential: "luks2.ErrInvalidCredential",
	luks2.ErrPermissionDenied:  "luks2.ErrPermissionDenied",
	ErrPassphraseMismatch:      "cli.ErrPassphraseMismatch",
	luks2.ErrProtectedMemory:   "luks2.ErrProtectedMemory",
	luks2.ErrDeviceNotFound:    "luks2.ErrDeviceNotFound",
	luks2.ErrNotLUKS2:          "luks2.ErrNotLUKS2",
	luks2.ErrInvalidHeader:     "luks2.ErrInvalidHeader",
	luks2.ErrDeviceInUse:       "luks2.ErrDeviceInUse",
	luks2.ErrLockContended:     "luks2.ErrLockContended",
	dmcrypt.ErrActive:          "dmcrypt.ErrActive",
	dmcrypt.ErrBusy:            "dmcrypt.ErrBusy",
}

// surfaceUpdate reports whether the goldens are to be rewritten.
func surfaceUpdate() bool { return os.Getenv(surfaceUpdateEnv) != "" }

// resolveVerb finds the command a registered verb ("token show") names.
func resolveVerb(t *testing.T, verb string) *command {
	t.Helper()
	words := strings.Fields(verb)
	cmd, ok := registry()[words[0]]
	if !ok {
		t.Fatalf("verb %q: no command %q", verb, words[0])
	}
	for _, w := range words[1:] {
		next, ok := cmd.sub[w]
		if !ok {
			t.Fatalf("verb %q: no subcommand %q", verb, w)
		}
		cmd = next
	}
	if cmd.run == nil {
		t.Fatalf("verb %q has no run function", verb)
	}
	return cmd
}

// cliSurface lists the luks2 command's verbs, flags and exit statuses, one
// tab-separated line each.
// globalForms runs each candidate global form through dispatch and lists the
// ones that work, one "global" line per group: a help form must exit 0 and
// print topUsage, a version form must exit 0 and print the version line. A
// form dropped from dispatch therefore drops out of the listing. An alias
// added to dispatch is not found unless it is added to the candidates here.
func globalForms(t *testing.T) []string {
	t.Helper()
	groups := []struct {
		candidates []string
		ok         func(out []byte) bool
	}{
		{[]string{"help", "-h", "--help"}, func(out []byte) bool { return string(out) == topUsage }},
		{[]string{"version", "-v", "--version"}, func(out []byte) bool { return bytes.HasPrefix(out, []byte("luks2 version ")) }},
	}
	var lines []string
	for _, g := range groups {
		kept := []string{"global"}
		for _, form := range g.candidates {
			if code, out := runSurface(t, "", form); code == 0 && g.ok(out) {
				kept = append(kept, form)
			}
		}
		lines = append(lines, strings.Join(kept, "\t"))
	}
	return lines
}

func cliSurface(t *testing.T) []string {
	t.Helper()
	lines := globalForms(t)

	verbs := RegisteredVerbs()
	sort.Strings(verbs)
	for _, verb := range verbs {
		cmd := resolveVerb(t, verb)
		lines = append(lines, "verb\t"+verb)

		var captured []declaredFlag
		called := false
		saved := sys
		sys.flagCapture = func(d []declaredFlag) { captured, called = d, true }
		e, _, _, _, _ := newTestEnv(&bytes.Buffer{})
		err := cmd.run(context.Background(), e, nil)
		sys = saved

		if !called {
			// A verb that declares no flags must refuse a call with no
			// arguments, so the probe never reaches a device.
			var usage *UsageError
			if !errors.As(err, &usage) {
				t.Fatalf("verb %q declared no flags and returned %v, want a usage error", verb, err)
			}
			continue
		}
		if !errors.Is(err, errFlagsCaptured) {
			t.Fatalf("verb %q: run under the flag seam returned %v", verb, err)
		}
		for _, d := range captured {
			// The parser takes any number of leading dashes; a one-letter
			// flag is listed in its short form, the rest in the long form.
			dashes := "--"
			if len(d.name) == 1 {
				dashes = "-"
			}
			lines = append(lines, fmt.Sprintf("flag\t%s\t%s%s\t%s\t%s", verb, dashes, d.name, d.kind, d.def))
		}
	}

	for _, row := range exitTable {
		for _, sentinel := range row.is {
			name, ok := exitErrorNames[sentinel]
			if !ok {
				t.Fatalf("exitTable status %d: error %v has no name in exitErrorNames", row.code, sentinel)
			}
			lines = append(lines, fmt.Sprintf("exit\t%d\t%s", row.code, name))
		}
	}
	return lines
}

// readListing reads a listing file: one entry per line, blank lines and
// lines starting with # ignored.
func readListing(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s (record it: make api-baseline): %v", path, err)
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// TestCLISurface compares the luks2 command's verbs, flags (name, kind and
// default) and exit statuses with testdata/surface/luks2-cli.tsv, with the
// semantics of apidump surface: a listed line gone from the tree is an
// incompatible removal, an unlisted line is an addition to record.
func TestCLISurface(t *testing.T) {
	path := filepath.Join(surfaceDir, "luks2-cli.tsv")
	current := cliSurface(t)

	if surfaceUpdate() {
		header := "# The luks2 command's public surface: verbs, flags (name, kind, default)\n" +
			"# and exit statuses. Checked by make api-diff; rewritten by make api-baseline.\n"
		writeGolden(t, path, []byte(header+strings.Join(current, "\n")+"\n"))
		return
	}

	listed := readListing(t, path)
	inListing := make(map[string]bool, len(listed))
	for _, l := range listed {
		inListing[l] = true
	}
	inTree := make(map[string]bool, len(current))
	for _, l := range current {
		inTree[l] = true
	}
	for _, l := range listed {
		if !inTree[l] {
			t.Errorf("removed (incompatible): luks2 cli: %s", l)
		}
	}
	for _, l := range current {
		if !inListing[l] {
			t.Errorf("added (record it: make api-baseline): luks2 cli: %s", l)
		}
	}
}

// writeGolden writes a golden file, creating its directory.
func writeGolden(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// checkGolden compares got with testdata/surface/<name>.golden byte for byte,
// or rewrites it under LUKS2_SURFACE_UPDATE.
func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join(surfaceDir, name+".golden")
	if surfaceUpdate() {
		writeGolden(t, path, got)
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s (record it: make api-baseline): %v", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("luks2 cli output %s changed (incompatible unless recorded with make api-baseline):\ngot:\n%s\nwant:\n%s", name, got, want)
	}
}

// runSurface runs one luks2 command line through the dispatcher and returns
// its exit status and standard output.
func runSurface(t *testing.T, stdin string, args ...string) (int, []byte) {
	t.Helper()
	e, _, _, stdout, _ := newTestEnv(bytes.NewBufferString(stdin))
	code := dispatch(context.Background(), e, append([]string{"luks2"}, args...))
	return code, stdout.Bytes()
}

// TestCLISurfaceMachineOutput goldens the output scripts read: the bare
// numbers of token free and token count, the exit statuses of token exists
// and isluks, and the JSON of token show and token export.
func TestCLISurfaceMachineOutput(t *testing.T) {
	path := newTestVolumeImage(t, "surface.img")
	plain := newPlainImage(t, "surface-plain.img")

	var exits []string
	status := func(label string, code int) {
		exits = append(exits, fmt.Sprintf("%s\t%d", label, code))
	}

	code, _ := runSurface(t, "", "isluks", path)
	status("isluks luks2", code)
	code, _ = runSurface(t, "", "isluks", plain)
	status("isluks not-luks2", code)

	code, out := runSurface(t, testPassphrase+"\n", append(append([]string{"recovery", "add"}, fastKDFArgs...), path)...)
	if code != 0 {
		t.Fatalf("recovery add: exit %d, output %q", code, out)
	}

	code, out = runSurface(t, "", "token", "count", path)
	if code != 0 {
		t.Fatalf("token count: exit %d", code)
	}
	checkGolden(t, "token-count", out)

	code, out = runSurface(t, "", "token", "free", path)
	if code != 0 {
		t.Fatalf("token free: exit %d", code)
	}
	checkGolden(t, "token-free", out)

	code, _ = runSurface(t, "", "token", "exists", path, "0")
	status("token exists present", code)
	code, _ = runSurface(t, "", "token", "exists", path, "5")
	status("token exists absent", code)

	code, out = runSurface(t, "", "token", "show", path, "0")
	if code != 0 {
		t.Fatalf("token show: exit %d", code)
	}
	checkGolden(t, "token-show-systemd-recovery", out)

	code, out = runSurface(t, "", "token", "export", path, "0")
	if code != 0 {
		t.Fatalf("token export: exit %d", code)
	}
	checkGolden(t, "token-export-systemd-recovery", out)

	checkGolden(t, "exit-status", []byte(strings.Join(exits, "\n")+"\n"))
}
