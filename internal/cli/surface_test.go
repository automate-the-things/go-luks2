// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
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

// surfaceDir holds the CLI listing and the output goldens.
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
		{[]string{"version", "-v", "--version"}, func(out []byte) bool { return string(out) == "luks2 version "+Version+"\n" }},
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
// its exit status and standard output. A command that exits 0 must leave
// standard error empty: the goldens hold standard output only, so a stray
// warning would otherwise go unseen.
func runSurface(t *testing.T, stdin string, args ...string) (int, []byte) {
	t.Helper()
	e, _, _, stdout, stderr := newTestEnv(bytes.NewBufferString(stdin))
	code := dispatch(context.Background(), e, append([]string{"luks2"}, args...))
	if code == 0 && stderr.Len() > 0 {
		t.Errorf("luks2 %s: exit 0 with standard error %q, want none", strings.Join(args, " "), stderr)
	}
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

// surfaceVolumeDir holds the volumes of earlier releases. Their UUID, label,
// keyslots and tokens are fixed, so what the CLI prints about them is too.
const surfaceVolumeDir = "../../pkg/luks2/testdata/releases"

// surfaceDevice stands for the volume's temporary path in the text goldens,
// the only part of the text that differs between runs.
const surfaceDevice = "<device>"

// newReleaseVolumeImage unpacks the release volume of the given stem into a
// temporary file and returns its absolute path, the form the commands print:
// t.TempDir is relative when TMPDIR or GOTMPDIR is.
func newReleaseVolumeImage(t *testing.T, stem string) string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(surfaceVolumeDir, stem+".img.gz.b64"))
	if err != nil {
		t.Fatalf("read image: %v", err)
	}
	zr, err := gzip.NewReader(base64.NewDecoder(base64.StdEncoding, bytes.NewReader(text)))
	if err != nil {
		t.Fatalf("gunzip image: %v", err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip image: %v", err)
	}
	path, err := filepath.Abs(filepath.Join(t.TempDir(), "surface-text.img"))
	if err != nil {
		t.Fatalf("resolve image path: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write image: %v", err)
	}
	return path
}

// TestCLISurfaceTextOutput goldens the whole text info, keyslots, token list
// and header show print. The PBKDF2 volume has two keyslots and a token; the
// Argon2id volume has one keyslot and no token.
func TestCLISurfaceTextOutput(t *testing.T) {
	volumes := []struct{ name, stem string }{
		{"pbkdf2", "v1.0.19-alpha"},
		{"argon2id", "v1.0.19-alpha-argon2id"},
	}
	verbs := [][]string{{"info"}, {"keyslots"}, {"token", "list"}, {"header", "show"}}
	for _, vol := range volumes {
		path := newReleaseVolumeImage(t, vol.stem)
		for _, verb := range verbs {
			name := "text-" + strings.Join(verb, "-") + "-" + vol.name
			t.Run(name, func(t *testing.T) {
				code, out := runSurface(t, "", append(append([]string{}, verb...), path)...)
				if code != 0 {
					t.Fatalf("exit %d, output %q", code, out)
				}
				checkGolden(t, name, bytes.ReplaceAll(out, []byte(path), []byte(surfaceDevice)))
			})
		}
	}
}

// surplusFixture is one verb call of TestCLISurfaceSurplusArguments: the
// environment, its fakes, the valid arguments and the volume they name.
type surplusFixture struct {
	e      *env
	act    *fakeActivator
	mnt    *fakeMounter
	stdout *bytes.Buffer
	args   []string
}

// surplusCase sets up a fresh valid call of a verb and checks that the call
// reached its target. A nil check means a nil error is the proof (isluks,
// testkey and token exists return an error when their target is absent).
type surplusCase struct {
	setup func(t *testing.T) surplusFixture
	check func(fx surplusFixture) bool
}

// surplusEnv builds a fixture around stdin and args.
func surplusEnv(stdin string, args ...string) surplusFixture {
	e, act, mnt, stdout, _ := newTestEnv(bytes.NewBufferString(stdin))
	return surplusFixture{e: e, act: act, mnt: mnt, stdout: stdout, args: args}
}

// withKDF prefixes args with the fast KDF options.
func withKDF(args ...string) []string {
	return append(append([]string{}, fastKDFArgs...), args...)
}

// surplusVolumeWithToken returns a test volume holding a user-defined token 0.
func surplusVolumeWithToken(t *testing.T) string {
	t.Helper()
	path := newTestVolumeImage(t, "surplus-token.img")
	e, _, _, _, _ := newTestEnv(bytes.NewBufferString(`{"type":"user-defined","keyslots":["0"]}`))
	if err := runTokenImport(context.Background(), e, []string{"--file", "-", path, "0"}); err != nil {
		t.Fatalf("token import: %v", err)
	}
	return path
}

// printed reports whether the call wrote to standard output.
func printed(fx surplusFixture) bool { return fx.stdout.Len() > 0 }

// surplusCases holds one entry per registered verb.
func surplusCases() map[string]surplusCase {
	vol := func(t *testing.T) string { return newTestVolumeImage(t, "surplus.img") }
	plain := func(stdin string, f func(path string) []string) func(t *testing.T) surplusFixture {
		return func(t *testing.T) surplusFixture { return surplusEnv(stdin, f(vol(t))...) }
	}
	token := func(stdin string, f func(path string) []string) func(t *testing.T) surplusFixture {
		return func(t *testing.T) surplusFixture { return surplusEnv(stdin, f(surplusVolumeWithToken(t))...) }
	}
	return map[string]surplusCase{
		"addkey":    {plain(testPassphrase+"\n"+testSecondPassphrase+"\n", func(p string) []string { return withKDF(p) }), printed},
		"changekey": {plain(testPassphrase+"\nreplacement\n", func(p string) []string { return withKDF(p, "0") }), printed},
		"close": {func(t *testing.T) surplusFixture { return surplusEnv("", "surplus-name") },
			func(fx surplusFixture) bool {
				return len(fx.act.deactivated) == 1 && fx.act.deactivated[0] == "surplus-name"
			}},
		"create": {func(t *testing.T) surplusFixture {
			return surplusEnv(testPassphrase+"\n", withKDF(filepath.Join(t.TempDir(), "surplus.luks"), "24M", "ext4")...)
		}, func(fx surplusFixture) bool { return len(fx.mnt.makeTypes) == 1 && fx.mnt.makeTypes[0] == "ext4" }},
		"header restore": {func(t *testing.T) surplusFixture {
			path := vol(t)
			damagePrimary(t, path)
			return surplusEnv("", "--yes", path)
		}, printed},
		"header secondary": {plain("", func(p string) []string { return []string{p} }), printed},
		"header show":      {plain("", func(p string) []string { return []string{p} }), printed},
		"info":             {plain("", func(p string) []string { return []string{p} }), printed},
		"isluks":           {plain("", func(p string) []string { return []string{p} }), nil},
		"keyslots":         {plain("", func(p string) []string { return []string{p} }), printed},
		"killslot": {func(t *testing.T) surplusFixture {
			return surplusEnv(testPassphrase+"\n", newTwoSlotVolumeImage(t, "surplus-two.img"), "1")
		}, printed},
		"mount": {func(t *testing.T) surplusFixture {
			fx := surplusEnv("", "--type", "ext4", "surplus-name", filepath.Join(t.TempDir(), "mnt"))
			fx.act.mapping = mapping{name: "surplus-name"}
			return fx
		}, func(fx surplusFixture) bool { return len(fx.mnt.mountCalls) == 1 }},
		"open": {plain(testPassphrase+"\n", func(p string) []string { return []string{p, "surplus-name"} }),
			func(fx surplusFixture) bool {
				return len(fx.act.activated) == 1 && fx.act.activated[0] == "surplus-name"
			}},
		"recovery add":      {plain(testPassphrase+"\n", func(p string) []string { return withKDF(p) }), printed},
		"recovery generate": {func(t *testing.T) surplusFixture { return surplusEnv("") }, printed},
		"recovery verify": {func(t *testing.T) surplusFixture {
			path := vol(t)
			file := filepath.Join(t.TempDir(), "recovery.key")
			e, _, _, _, _ := newTestEnv(bytes.NewBufferString(testPassphrase + "\n"))
			if err := runRecoveryAdd(context.Background(), e, withKDF("--output", file, path)); err != nil {
				t.Fatalf("recovery add: %v", err)
			}
			return surplusEnv("", "--recovery-file", file, path)
		}, printed},
		"removekey": {func(t *testing.T) surplusFixture {
			return surplusEnv(testSecondPassphrase+"\n", newTwoSlotVolumeImage(t, "surplus-two.img"), "1")
		}, printed},
		"testkey":      {plain(testPassphrase+"\n", func(p string) []string { return []string{p} }), nil},
		"token count":  {plain("", func(p string) []string { return []string{p} }), printed},
		"token exists": {token("", func(p string) []string { return []string{p, "0"} }), nil},
		"token export": {token("", func(p string) []string { return []string{p, "0"} }), printed},
		"token free":   {plain("", func(p string) []string { return []string{p} }), printed},
		"token import": {plain(`{"type":"user-defined","keyslots":["0"]}`, func(p string) []string { return []string{"--file", "-", p, "0"} }), printed},
		"token list":   {plain("", func(p string) []string { return []string{p} }), printed},
		"token remove": {token("", func(p string) []string { return []string{p, "0"} }), printed},
		"token show":   {token("", func(p string) []string { return []string{p, "0"} }), printed},
		"unmount": {func(t *testing.T) surplusFixture {
			fx := surplusEnv("", filepath.Join(t.TempDir(), "mnt"))
			fx.mnt.mounted = true
			return fx
		}, func(fx surplusFixture) bool { return len(fx.mnt.unmountCalls) == 1 }},
		"wipe": {plain("", func(p string) []string { return []string{"--batch-mode", p} }), printed},
	}
}

// TestCLISurfaceSurplusArguments goldens what every verb, and the global help
// and version forms, do with a surplus positional word and a surplus option
// appended to a valid call: ignored (the call succeeds and reaches its
// target) or refused (a usage error). A verb with no entry fails the test.
func TestCLISurfaceSurplusArguments(t *testing.T) {
	cases := surplusCases()
	verbs := RegisteredVerbs()
	registered := make(map[string]bool, len(verbs))
	for _, v := range verbs {
		registered[v] = true
		if _, ok := cases[v]; !ok {
			t.Errorf("verb %q has no surplus-argument case: add one", v)
		}
	}
	for v := range cases {
		if !registered[v] {
			t.Errorf("surplus-argument case %q names no registered verb", v)
		}
	}
	if t.Failed() {
		t.FailNow()
	}

	ctx := context.Background()
	call := func(verb string, c surplusCase, extra ...string) string {
		fx := c.setup(t)
		args := append(append([]string{}, fx.args...), extra...)
		err := resolveVerb(t, verb).run(ctx, fx.e, args)
		var usage *UsageError
		switch {
		case err == nil && (c.check == nil || c.check(fx)):
			return "ignored"
		case errors.As(err, &usage):
			return "refused"
		default:
			t.Fatalf("%s %q: error %v (or the call did not reach its target)", verb, args, err)
			return ""
		}
	}

	var lines []string
	for _, verb := range verbs {
		c := cases[verb]
		word := call(verb, c, "surplus")
		if word == "refused" && call(verb, c) != "ignored" {
			t.Fatalf("%s: the valid call without the surplus word does not succeed", verb)
		}
		option := call(verb, c, "--surplus")
		lines = append(lines, verb+"\t"+word+"\t"+option)
	}

	for _, form := range []string{"help", "version"} {
		code, want := runSurface(t, "", form)
		if code != 0 {
			t.Fatalf("%s: exit %d", form, code)
		}
		result := func(extra string) string {
			code, out := runSurface(t, "", form, extra)
			if code == 0 && bytes.Equal(out, want) {
				return "ignored"
			}
			return "refused"
		}
		lines = append(lines, "global "+form+"\t"+result("surplus")+"\t"+result("--surplus"))
	}

	sort.Strings(lines)
	checkGolden(t, "surplus-arguments", []byte(strings.Join(lines, "\n")+"\n"))
}
