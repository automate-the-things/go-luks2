package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const assetTag = "v1.0.3-rc.1"

// writeAssets writes the release assets of assetTag into a new directory:
// both binaries and a checksums.txt listing them.
func writeAssets(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var sums strings.Builder
	for _, arch := range releaseArches {
		name := releaseBinary(assetTag, arch)
		body := []byte("binary " + arch)
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		sums.WriteString(hex.EncodeToString(sum[:]) + "  " + name + "\n")
	}
	writeChecksums(t, dir, sums.String())
	return dir
}

func writeChecksums(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, checksumsFile), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readChecksums(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, checksumsFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestVerifyChecksumsPassesGoodAssets(t *testing.T) {
	dir := writeAssets(t)
	// sha256sum's binary-mode marker and a blank line are accepted too.
	writeChecksums(t, dir, strings.Replace(readChecksums(t, dir), "  luks-", " *luks-", 1)+"\n")
	if problems, err := verifyChecksums(dir, assetTag); err != nil {
		t.Fatalf("verifyChecksums = %v %v", problems, err)
	}
}

func TestVerifyChecksumsFails(t *testing.T) {
	amd64 := releaseBinary(assetTag, "amd64")
	arm64 := releaseBinary(assetTag, "arm64")
	cases := []struct {
		name  string
		spoil func(t *testing.T, dir string)
		want  string
	}{
		{"bad hash", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, amd64), []byte("tampered"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, amd64 + ": FAILED checksum"},
		{"missing file", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, arm64)); err != nil {
				t.Fatal(err)
			}
		}, arm64 + ": FAILED open or read"},
		{"unlisted binary", func(t *testing.T, dir string) {
			lines := strings.SplitAfter(readChecksums(t, dir), "\n")
			writeChecksums(t, dir, lines[0])
		}, arm64 + ": not listed in checksums.txt"},
		{"malformed line", func(t *testing.T, dir string) {
			writeChecksums(t, dir, readChecksums(t, dir)+"nothex  x\n")
		}, "line 3: not a sha256sum line"},
		{"path in name", func(t *testing.T, dir string) {
			writeChecksums(t, dir, readChecksums(t, dir)+strings.Repeat("a", 64)+"  ../etc/passwd\n")
		}, "line 3: not a sha256sum line"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := writeAssets(t)
			c.spoil(t, dir)
			problems, err := verifyChecksums(dir, assetTag)
			if !errors.Is(err, ErrBadAssets) {
				t.Fatalf("err = %v, want ErrBadAssets", err)
			}
			if !strings.Contains(strings.Join(problems, "\n"), c.want) {
				t.Errorf("problems %q lack %q", problems, c.want)
			}
		})
	}
}

func TestVerifyChecksumsNeedsTheFile(t *testing.T) {
	if _, err := verifyChecksums(t.TempDir(), assetTag); !errors.Is(err, ErrBadAssets) {
		t.Fatalf("err = %v, want ErrBadAssets", err)
	}
}

func TestParseChecksumLine(t *testing.T) {
	hash := strings.Repeat("Ab", 32)
	cases := []struct {
		line, name string
		ok         bool
	}{
		{hash + "  luks", "luks", true},
		{hash + " *luks", "luks", true},
		{hash + " luks", "", false},
		{hash + "  ", "", false},
		{hash, "", false},
		{hash[:62] + "  luks", "", false},
		{strings.Repeat("zz", 32) + "  luks", "", false},
		{hash + "  a/b", "", false},
		{hash + "  ..", "", false},
	}
	for _, c := range cases {
		sum, name, ok := parseChecksumLine(c.line)
		if ok != c.ok || name != c.name || (ok && sum != strings.ToLower(hash)) {
			t.Errorf("parseChecksumLine(%q) = %q %q %v", c.line, sum, name, ok)
		}
	}
}

// versionRunner fakes the release binary: it reports out, or fails.
func versionRunner(out string, fail bool, calls *[]string) execFunc {
	return func(dir string, combined bool, argv ...string) ([]byte, error) {
		call := strings.Join(argv, " ")
		if target, err := os.Readlink(filepath.Join(dir, argv[0])); err == nil {
			call += " -> " + target
		}
		*calls = append(*calls, call)
		if fail {
			return []byte("exec format error"), errors.New("exit status 126")
		}
		return []byte(out), nil
	}
}

func TestVerifyChecksumsStaysInDir(t *testing.T) {
	dir := writeAssets(t)
	outside := filepath.Join(filepath.Dir(dir), "outside-"+filepath.Base(dir))
	body := []byte("outside")
	if err := os.WriteFile(outside, body, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(outside) })
	sum := sha256.Sum256(body)
	f, err := os.OpenFile(filepath.Join(dir, checksumsFile), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	// A plain name, linked out of the assets directory.
	name := "escape"
	if err := os.Symlink(outside, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(hex.EncodeToString(sum[:]) + "  " + name + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	problems, err := verifyChecksums(dir, assetTag)
	if !errors.Is(err, ErrBadAssets) || len(problems) != 1 || problems[0] != name+": FAILED open or read" {
		t.Fatalf("verifyChecksums = %q, %v", problems, err)
	}
}

func TestCheckAssetsVersion(t *testing.T) {
	cases := []struct {
		name, out string
		fail      bool
		want      string // "" for a pass
	}{
		{"names the tag", "luks2 version " + assetTag + "\n", false, ""},
		{"wrong version", "luks2 version dev\n", false, "does not report " + assetTag},
		{"does not run", "", true, "exec format error"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var calls []string
			var out bytes.Buffer
			chk := checker{exec: versionRunner(c.out, c.fail, &calls), stdout: &out, goos: "linux", goarch: "amd64"}
			dir := writeAssets(t)
			failures := chk.checkAssets(dir, assetTag)
			if len(calls) != 1 || calls[0] != releaseProgram+" version -> "+filepath.Join(dir, releaseBinary(assetTag, "amd64")) {
				t.Fatalf("calls = %q", calls)
			}
			if c.want == "" {
				if len(failures) != 0 {
					t.Fatalf("failures = %v", failures)
				}
				if !strings.Contains(out.String(), "version names "+assetTag) {
					t.Errorf("stdout = %q", out.String())
				}
				return
			}
			if len(failures) != 1 || !strings.Contains(failures[0].Error(), c.want) {
				t.Fatalf("failures = %v, want %q", failures, c.want)
			}
		})
	}
}

func TestCheckAssetsSkipsVersionOffLinuxAmd64(t *testing.T) {
	var calls []string
	var out bytes.Buffer
	chk := checker{exec: versionRunner("", true, &calls), stdout: &out, goos: "darwin", goarch: "arm64"}
	if failures := chk.checkAssets(writeAssets(t), assetTag); len(failures) != 0 {
		t.Fatalf("failures = %v", failures)
	}
	if len(calls) != 0 {
		t.Errorf("ran %q off linux/amd64", calls)
	}
	if !strings.Contains(out.String(), "skipped: not linux/amd64") {
		t.Errorf("stdout = %q", out.String())
	}
}

func TestCheckWithAssets(t *testing.T) {
	f, c, out := newFake(t)
	c.goos, c.goarch = "linux", "amd64"
	c.exec = func(dir string, combined bool, argv ...string) ([]byte, error) {
		if argv[len(argv)-1] == "version" {
			return []byte("luks2 version " + assetTag + "\n"), nil
		}
		return f.exec(dir, combined, argv...)
	}
	dir := writeAssets(t)
	var stderr bytes.Buffer
	if code := c.main([]string{"-assets", dir, assetTag}, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	for _, want := range []string{"ok: checksums.txt matches", "PASS: consumer check of " + assetTag} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout lacks %q: %q", want, out.String())
		}
	}

	if err := os.Remove(filepath.Join(dir, releaseBinary(assetTag, "arm64"))); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := c.main([]string{"-assets", dir, assetTag}, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "FAILED open or read") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestRunRefusesAnUnknownFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-nope"}, &stdout, &stderr); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "-assets DIR") {
		t.Errorf("stderr = %q", stderr.String())
	}
}
