package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// TestTokenCommandsRefuseAMissingDevice runs every token command against a
// path that does not exist, so each fails at luks2.Open.
func TestTokenCommandsRefuseAMissingDevice(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.img")
	cases := []struct {
		name string
		run  func(context.Context, *env, []string) error
		args []string
	}{
		{"show", runTokenShow, []string{missing, "0"}},
		{"export", runTokenExport, []string{missing, "0"}},
		{"import", runTokenImport, []string{"--file", "-", missing, "0"}},
		{"remove", runTokenRemove, []string{missing, "0"}},
		{"free", runTokenFree, []string{missing}},
		{"exists", runTokenExists, []string{missing, "0"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, _, _, _, _ := newTestEnv(bytes.NewBufferString(`{"type":"x","keyslots":[]}`))
			if err := c.run(context.Background(), e, c.args); err == nil {
				t.Fatalf("token %s: want an error for a device that does not exist", c.name)
			}
		})
	}
}

// TestTokenCommandsRefuseABadTokenID covers the id argument of each command.
func TestTokenCommandsRefuseABadTokenID(t *testing.T) {
	path := newTestVolumeImage(t, "token-bad-id.img")
	cases := []struct {
		name string
		run  func(context.Context, *env, []string) error
		args []string
	}{
		{"show", runTokenShow, []string{path, "x"}},
		{"export", runTokenExport, []string{path, "x"}},
		{"import", runTokenImport, []string{"--file", "-", path, "x"}},
		{"remove", runTokenRemove, []string{path, "x"}},
		{"exists", runTokenExists, []string{path, "x"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, _, _, _, _ := newTestEnv(&bytes.Buffer{})
			if err := c.run(context.Background(), e, c.args); err == nil {
				t.Fatalf("token %s: want an error for an id that is not a number", c.name)
			}
		})
	}
}

// An option given where a single-token command expects its device is a usage
// error that names the option, with or without the token id after it.
func TestTokenCommandsRefuseAnOptionAsTheDevice(t *testing.T) {
	for _, verb := range []string{"show", "remove", "exists"} {
		for _, option := range []string{"--foo", "-x", "--foo=bar"} {
			for _, args := range [][]string{{option, "0"}, {option}} {
				e, _, _, stdout, stderr := newTestEnv(&bytes.Buffer{})
				line := append([]string{"luks2", "token", verb}, args...)
				if code := dispatch(context.Background(), e, line); code != 1 {
					t.Errorf("%q: exit status = %d, want 1", line, code)
				}
				if want := "usage: token " + verb + ": unknown option " + option; !strings.Contains(stderr.String(), want) {
					t.Errorf("%q: stderr = %q, want %q", line, stderr.String(), want)
				}
				if stdout.Len() != 0 {
					t.Errorf("%q: stdout = %q, want none", line, stdout.String())
				}
			}
		}
	}
}

// TestRunTokenImportFailures covers the input side of import: a --file that
// cannot be read, JSON that is not a token, and standard input past the bound.
func TestRunTokenImportFailures(t *testing.T) {
	path := newTestVolumeImage(t, "token-import-fail.img")

	t.Run("unreadable file", func(t *testing.T) {
		e, _, _, _, _ := newTestEnv(&bytes.Buffer{})
		missing := filepath.Join(t.TempDir(), "nope.json")
		if err := runTokenImport(context.Background(), e, []string{"--file", missing, path, "3"}); err == nil {
			t.Fatal("want an error for a --file that does not exist")
		}
	})
	t.Run("not json", func(t *testing.T) {
		e, _, _, _, _ := newTestEnv(bytes.NewBufferString("this is not json"))
		if err := runTokenImport(context.Background(), e, []string{"--file", "-", path, "3"}); err == nil {
			t.Fatal("want an error for JSON that does not parse")
		}
	})
	t.Run("oversized stdin", func(t *testing.T) {
		e, _, _, _, _ := newTestEnv(bytes.NewBuffer(bytes.Repeat([]byte("a"), maxTokenJSONSize+1)))
		if err := runTokenImport(context.Background(), e, []string{"--file", "-", path, "3"}); err == nil {
			t.Fatal("want an error for standard input past the bound")
		}
	})
}

// JSON null is not a token object: a usage error, like any other input that
// is not one. An object with no type is a token the library refuses.
func TestTokenImportRefusesJSONNull(t *testing.T) {
	path := newTestVolumeImage(t, "token-import-null.img")
	for _, c := range []struct {
		input string
		usage bool
	}{
		{"null", true},
		{" null\n", true},
		{"[]", true},
		{"{}", false},
	} {
		e, _, _, _, stderr := newTestEnv(bytes.NewBufferString(c.input))
		code := dispatch(context.Background(), e, []string{"luks2", "token", "import", "--file", "-", path, "3"})
		if code != 1 {
			t.Errorf("input %q: exit status = %d, want 1", c.input, code)
		}
		if got := strings.Contains(stderr.String(), "usage: token import: invalid token JSON"); got != c.usage {
			t.Errorf("input %q: stderr = %q, usage error = %v, want %v", c.input, stderr.String(), got, c.usage)
		}
	}
}

// TestRunTokenExportRefusesAnUncreatableFile points --file into a directory
// that does not exist, for a token that does.
func TestRunTokenExportRefusesAnUncreatableFile(t *testing.T) {
	path := newTestVolumeImage(t, "token-export-fail.img")
	e, _, _, _, _ := newTestEnv(bytes.NewBufferString(`{"type":"test-token","keyslots":[]}`))
	if err := runTokenImport(context.Background(), e, []string{"--file", "-", path, "3"}); err != nil {
		t.Fatalf("runTokenImport: %v", err)
	}
	out := filepath.Join(t.TempDir(), "no-such-dir", "token.json")
	if err := runTokenExport(context.Background(), e, []string{"--file", out, path, "3"}); err == nil {
		t.Fatal("runTokenExport: want an error for a --file in a missing directory")
	}
}
