package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/test/internal/labstrings"
)

func TestParseArgs(t *testing.T) {
	cases := []struct {
		args []string
		want string
		err  error
	}{
		{nil, "", nil},
		{[]string{""}, "", nil},
		{[]string{"v1.0.3-rc.1"}, "v1.0.3-rc.1", nil},
		{[]string{"v0.2.1-alpha"}, "v0.2.1-alpha", nil},
		{[]string{"v1.0.0"}, "v1.0.0", nil},
		{[]string{"1.0.0"}, "", ErrUsage},
		{[]string{"v1.0"}, "", ErrUsage},
		{[]string{"v01.0.0"}, "", ErrUsage},
		{[]string{"v1.0.0;rm"}, "", ErrUsage},
		{[]string{"v1.0.0", "v1.0.1"}, "", ErrUsage},
	}
	for _, c := range cases {
		got, err := parseArgs(c.args)
		if !errors.Is(err, c.err) || (c.err == nil && err != nil) {
			t.Errorf("parseArgs(%q) error = %v, want %v", c.args, err, c.err)
		}
		if got != c.want {
			t.Errorf("parseArgs(%q) = %q, want %q", c.args, got, c.want)
		}
	}
}

func TestRunRefusesBadArgumentsWithExitTwo(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"latest"}, &stdout, &stderr); code != 2 {
		t.Fatalf("run exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "usage:") {
		t.Errorf("stderr lacks usage: %q", stderr.String())
	}
}

func TestNewestTag(t *testing.T) {
	got, err := newestTag("\nrelease-notes\nv1.0.3-rc.1\nv1.0.0-rc.4\n")
	if err != nil || got != "v1.0.3-rc.1" {
		t.Fatalf("newestTag = %q, %v; want v1.0.3-rc.1", got, err)
	}
	if _, err := newestTag("other\n"); !errors.Is(err, ErrNoTag) {
		t.Fatalf("newestTag with no version tag: err = %v, want ErrNoTag", err)
	}
}

func TestStrippedAtPublishFlagsInternalPaths(t *testing.T) {
	entries := []labstrings.Entry{
		{Path: "go.mod", Kind: labstrings.KindFile},
		{Path: "pkg/luks2/volume.go", Kind: labstrings.KindFile},
		{Path: "CLAUDE.md", Kind: labstrings.KindFile},
		{Path: "docs/plans/533.md", Kind: labstrings.KindFile},
	}
	found := strippedAtPublish(entries)
	var paths []string
	for _, f := range found {
		paths = append(paths, f.Path)
	}
	if strings.Join(paths, ",") != "CLAUDE.md,docs/plans/533.md" {
		t.Fatalf("strippedAtPublish = %v, want CLAUDE.md and docs/plans/533.md", paths)
	}
	if got := strippedAtPublish(entries[:2]); len(got) != 0 {
		t.Fatalf("strippedAtPublish of a clean tree = %v, want none", got)
	}
}

func TestModuleInfo(t *testing.T) {
	mod, goV, err := moduleInfo([]byte("// c\nmodule github.com/x/y // trailing\n\ngo 1.27.4\n\nrequire (\n\ta v1\n)\n"))
	if err != nil || mod != "github.com/x/y" || goV != "1.27.4" {
		t.Fatalf("moduleInfo = %q %q %v", mod, goV, err)
	}
	if _, _, err := moduleInfo([]byte("go 1.27\n")); !errors.Is(err, ErrBadModule) {
		t.Fatalf("moduleInfo without module: err = %v, want ErrBadModule", err)
	}
}

func TestConsumerGoModReplacesTheTagWithTheExport(t *testing.T) {
	got := consumerGoMod("github.com/x/y", "1.27.4", "v1.0.3-rc.1", "/tmp/export")
	for _, want := range []string{
		"module " + consumerModule + "\n",
		"go 1.27.4\n",
		"require github.com/x/y v1.0.3-rc.1\n",
		"replace github.com/x/y v1.0.3-rc.1 => /tmp/export\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("consumer go.mod lacks %q:\n%s", want, got)
		}
	}
}

func TestConsumerProgramNamesTheSeam(t *testing.T) {
	for _, name := range []string{
		"AddKeyslot", "Enroll", "UnlockWithProvider", "keyprovider.NewFIDO2", "keyprovider.NewCommand",
		"NewRecoveryKey", "AddRecoveryKey", "RemoveKeyslot", "ChangeKeyslot", "MigrateToFIPS", ".Unlock\n",
	} {
		if !strings.Contains(consumerProgram, name) {
			t.Errorf("consumer program does not name %s", name)
		}
	}
}

func TestOutside(t *testing.T) {
	root := filepath.FromSlash("/r/repo")
	cases := map[string]bool{
		"/tmp/x":         true,
		"/r/repo2":       true,
		"/r":             true,
		"/r/repo":        false,
		"/r/repo/sub":    false,
		"/r/repo/..x/in": false,
	}
	for dir, want := range cases {
		if got := outside(root, filepath.FromSlash(dir)); got != want {
			t.Errorf("outside(%s, %s) = %v, want %v", root, dir, got, want)
		}
	}
}

func TestSafeName(t *testing.T) {
	for _, bad := range []string{"../x", "/etc/passwd", ".", "a/../../x"} {
		if _, err := safeName(bad); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("safeName(%q) err = %v, want ErrUnsafePath", bad, err)
		}
	}
	if got, err := safeName("pkg/luks2/"); err != nil || got != "pkg/luks2" {
		t.Errorf("safeName(pkg/luks2/) = %q, %v", got, err)
	}
}

func TestExtractListsFilesAndSymlinks(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	write := func(h *tar.Header, body string) {
		t.Helper()
		h.Size = int64(len(body))
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	write(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": "abc"}}, "")
	write(&tar.Header{Typeflag: tar.TypeDir, Name: "pkg/", Mode: 0o755}, "")
	write(&tar.Header{Typeflag: tar.TypeReg, Name: "pkg/a.go", Mode: 0o644}, "package a\n")
	write(&tar.Header{Typeflag: tar.TypeSymlink, Name: "link", Linkname: "pkg/a.go"}, "")
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	entries, err := extract(&buf, dir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "pkg"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm&0o007 != 0 {
		t.Errorf("extracted directory has mode %#o, want no access for others", perm)
	}
	if len(entries) != 2 || entries[0].Path != "pkg/a.go" || entries[0].Kind != labstrings.KindFile ||
		entries[1].Path != "link" || entries[1].Kind != labstrings.KindSymlink {
		t.Fatalf("extract entries = %+v", entries)
	}
}

func TestExtractRefusesOtherEntryTypesAndBadArchives(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeFifo, Name: "fifo"}); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	if _, err := extract(&buf, t.TempDir()); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("fifo: err = %v, want ErrUnsafePath", err)
	}
	if _, err := extract(strings.NewReader("not a tar archive at all, but long enough to be read as a header block"+strings.Repeat("x", 600)), t.TempDir()); err == nil {
		t.Fatal("garbage archive: no error")
	}
}

// tarEntries builds a tar of headers; a TypeReg header gets body "x".
func tarEntries(t *testing.T, hdrs ...*tar.Header) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range hdrs {
		body := ""
		if h.Typeflag == tar.TypeReg {
			body = "x"
		}
		h.Size = int64(len(body))
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

// onlyExport fails when the parent of export holds anything but export.
func onlyExport(t *testing.T, parent string) {
	t.Helper()
	got, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name() != "export" {
		names := make([]string, 0, len(got))
		for _, e := range got {
			names = append(names, e.Name())
		}
		t.Fatalf("outside the export: %v", names)
	}
}

func TestExtractRefusesEscapingEntries(t *testing.T) {
	reg := func(name string) *tar.Header { return &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644} }
	sym := func(name, link string) *tar.Header {
		return &tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: link}
	}
	cases := map[string][]*tar.Header{
		"dot-dot name":         {reg("../x")},
		"absolute name":        {reg("/x")},
		"symlink to /etc":      {sym("etc", "/etc")},
		"symlink up two":       {sym("a", "../..")},
		"nested symlink up":    {sym("sub/a", "../../x")},
		"empty symlink target": {sym("a", "")},
		"through a symlink":    {&tar.Header{Typeflag: tar.TypeDir, Name: "sub/", Mode: 0o755}, sym("a", "sub"), reg("a/../../x")},
	}
	for name, hdrs := range cases {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			export := filepath.Join(parent, "export")
			if err := os.Mkdir(export, 0o755); err != nil {
				t.Fatal(err)
			}
			if _, err := extract(tarEntries(t, hdrs...), export); !errors.Is(err, ErrUnsafePath) {
				t.Fatalf("err = %v, want ErrUnsafePath", err)
			}
			onlyExport(t, parent)
		})
	}
}

func TestExtractNeverWritesThroughAnEscapingSymlink(t *testing.T) {
	// A symlink out of the export that is already on disk (the name checks
	// cannot see it) must not carry a later entry's write out of the export.
	parent := t.TempDir()
	export := filepath.Join(parent, "export")
	outside := filepath.Join(parent, "outside")
	for _, d := range []string{export, outside} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(export, "out")); err != nil {
		t.Fatal(err)
	}
	for _, h := range []*tar.Header{
		{Typeflag: tar.TypeReg, Name: "out/x", Mode: 0o644},
		{Typeflag: tar.TypeDir, Name: "out/d/", Mode: 0o755},
		{Typeflag: tar.TypeSymlink, Name: "out/l", Linkname: "x"},
	} {
		if _, err := extract(tarEntries(t, h), export); err == nil {
			t.Fatalf("%s through an escaping symlink: no error", h.Name)
		}
	}
	if got, err := os.ReadDir(outside); err != nil || len(got) != 0 {
		t.Fatalf("outside dir = %v, %v; want empty", got, err)
	}
}

func TestExtractNeedsTheExportDir(t *testing.T) {
	if _, err := extract(tarEntries(t), filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing export dir: no error")
	}
}

func TestStepErrorNamesTheStepAndIndentsOutput(t *testing.T) {
	err := &StepError{Step: "go vet ./...", Output: "a\nb", Err: errors.New("exit status 1")}
	want := "go vet ./...: exit status 1\n    a\n    b"
	if err.Error() != want {
		t.Fatalf("StepError = %q, want %q", err.Error(), want)
	}
	if got := tail("1\n2\n3\n", 2); got != "2\n3" {
		t.Fatalf("tail = %q", got)
	}
}

// fakeRepo answers the check's git and go commands without running them.
type fakeRepo struct {
	root    string
	tags    string
	files   map[string]string
	fail    map[string]string // first word after the tool (or "run") -> output
	archErr bool
	calls   []string
}

func (f *fakeRepo) exec(dir string, combined bool, argv ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(argv, " "))
	switch argv[0] {
	case "git":
		switch {
		case argv[len(argv)-1] == "--show-toplevel":
			return []byte(f.root + "\n"), nil
		case argv[3] == "-c":
			return []byte(f.tags), nil
		case argv[3] == "rev-parse":
			if !strings.Contains("\n"+f.tags+"\n", "\n"+strings.TrimPrefix(argv[6], "refs/tags/")+"\n") {
				return nil, errors.New("exit status 1")
			}
			return []byte("abc\n"), nil
		case argv[3] == "archive":
			if f.archErr {
				return nil, errors.New("exit status 128: fatal: not a valid object")
			}
			return tarOf(f.files), nil
		}
	case "go":
		if out, ok := f.fail[argv[1]]; ok {
			return []byte(out), errors.New("exit status 1")
		}
		return nil, nil
	default:
		if out, ok := f.fail["run"]; ok {
			return []byte(out), errors.New("exit status 1")
		}
		return []byte("NewRecoveryKey: ok\n"), nil
	}
	return nil, errors.New("unexpected command " + strings.Join(argv, " "))
}

func tarOf(files map[string]string) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	return buf.Bytes()
}

func newFake(t *testing.T) (*fakeRepo, checker, *bytes.Buffer) {
	t.Helper()
	f := &fakeRepo{
		root:  t.TempDir(),
		tags:  "v1.0.3-rc.1\nv1.0.0-rc.4",
		files: map[string]string{"go.mod": "module github.com/x/y\n\ngo 1.27.4\n", "pkg/a.go": "package a\n"},
		fail:  map[string]string{},
	}
	var out bytes.Buffer
	return f, checker{exec: f.exec, tmp: t.TempDir(), stdout: &out}, &out
}

func TestCheckPassesAndDefaultsToTheNewestTag(t *testing.T) {
	f, c, out := newFake(t)
	var stderr bytes.Buffer
	if code := c.main(nil, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(out.String(), "PASS: consumer check of v1.0.3-rc.1") {
		t.Fatalf("stdout = %q", out.String())
	}
	joined := strings.Join(f.calls, "\n")
	for _, want := range []string{"go mod tidy", "go build -mod=mod -o ", "go vet -mod=mod ./..."} {
		if !strings.Contains(joined, want) {
			t.Errorf("no %q among %v", want, f.calls)
		}
	}
}

func TestCheckReportsEveryFailure(t *testing.T) {
	f, c, _ := newFake(t)
	f.files["CLAUDE.md"] = "x"
	f.fail["vet"] = "main.go:1: bad"
	f.fail["run"] = "NewRecoveryKey: no"
	var stderr bytes.Buffer
	if code := c.main([]string{"v1.0.3-rc.1"}, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	for _, want := range []string{"consumer check failed", "published tree", "CLAUDE.md", "go vet", "main.go:1: bad", "run consumer"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr.String())
		}
	}
}

func TestCheckStopsAfterAFailedBuild(t *testing.T) {
	f, c, _ := newFake(t)
	f.fail["build"] = "undefined: luks2.Volume.Enroll"
	err := c.check("v1.0.3-rc.1", "")
	if !errors.Is(err, ErrCheckFailed) || !strings.Contains(err.Error(), "undefined") {
		t.Fatalf("err = %v", err)
	}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "go vet") {
			t.Fatalf("vet ran after a failed build: %v", f.calls)
		}
	}
}

func TestCheckRefusesWhatItCannotCheck(t *testing.T) {
	f, c, _ := newFake(t)
	if err := c.check("v9.9.9", ""); !errors.Is(err, ErrUsage) {
		t.Errorf("missing tag: err = %v, want ErrUsage", err)
	}
	f.tags = ""
	if err := c.check("", ""); !errors.Is(err, ErrNoTag) {
		t.Errorf("no tags: err = %v, want ErrNoTag", err)
	}
	f.tags = "v1.0.3-rc.1"
	f.archErr = true
	if err := c.check("", ""); err == nil || !strings.Contains(err.Error(), "git archive") {
		t.Errorf("archive failure: err = %v", err)
	}
	f.archErr = false
	delete(f.files, "go.mod")
	if err := c.check("", ""); !errors.Is(err, ErrCheckFailed) {
		t.Errorf("no go.mod: err = %v, want ErrCheckFailed", err)
	}
	f.files["go.mod"] = "go 1.27\n"
	if err := c.check("", ""); !errors.Is(err, ErrBadModule) {
		t.Errorf("go.mod without module: err = %v, want ErrBadModule", err)
	}
	f.files["go.mod"] = "module m\ngo 1.27\n"
	f.files["../escape"] = "x"
	if err := c.check("", ""); !errors.Is(err, ErrUnsafePath) {
		t.Errorf("escaping entry: err = %v, want ErrUnsafePath", err)
	}
	delete(f.files, "../escape")
	c.tmp = f.root
	if err := c.check("", ""); !errors.Is(err, ErrInsideRepo) {
		t.Errorf("temp dir in the repository: err = %v, want ErrInsideRepo", err)
	}
}

func TestSystemExecReportsStderr(t *testing.T) {
	if _, err := systemExec(t.TempDir(), false, "go", "no-such-subcommand"); err == nil || !strings.Contains(err.Error(), "no-such-subcommand") {
		t.Fatalf("systemExec err = %v", err)
	}
	out, err := systemExec(t.TempDir(), true, "go", "env", "GOWORK")
	if err != nil || strings.TrimSpace(string(out)) != "off" {
		t.Fatalf("systemExec combined = %q, %v; want GOWORK=off", out, err)
	}
}

func TestCommandRunsKnownProgramsOnly(t *testing.T) {
	for _, argv := range [][]string{{"git", "-C", "dir", "archive"}, {"go", "env"}, {consumerBinary}, {releaseProgram, "version"}} {
		cmd, err := command(argv)
		if err != nil {
			t.Fatalf("command(%q) err = %v", argv, err)
		}
		if strings.Join(cmd.Args, " ") != strings.Join(argv, " ") {
			t.Errorf("command(%q).Args = %q", argv, cmd.Args)
		}
	}
	for _, argv := range [][]string{nil, {"sh", "-c", "true"}, {"/usr/bin/git"}} {
		if _, err := command(argv); !errors.Is(err, ErrUnknownProgram) {
			t.Errorf("command(%q) err = %v, want ErrUnknownProgram", argv, err)
		}
	}
	if _, err := systemExec(t.TempDir(), true, "sh", "-c", "true"); !errors.Is(err, ErrUnknownProgram) {
		t.Errorf("systemExec(sh) err = %v, want ErrUnknownProgram", err)
	}
}

func TestReadInStaysInDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module m\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readIn(dir, "go.mod"); err != nil || string(got) != "module m\n" {
		t.Fatalf("readIn = %q, %v", got, err)
	}
	if _, err := readIn(filepath.Join(dir, "sub-missing"), "go.mod"); err == nil {
		t.Error("readIn of a missing dir succeeded")
	}
	if _, err := readIn(dir, "../"+filepath.Base(dir)+"/go.mod"); err == nil {
		t.Error("readIn left dir")
	}
}
