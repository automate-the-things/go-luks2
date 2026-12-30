// Command consumercheck checks a release tag from a consumer's point of view.
//
//	go run ./test/tools/consumercheck [-assets DIR] [vX.Y.Z[-pre]]
//
// With no argument it takes the v* tag with the highest version in the
// repository of the current directory. It makes the git archive export of the tag (the tree the
// release publishes: export-ignore paths left out) in a temporary directory
// outside the repository, checks that the export holds no path the
// releasability gate strips at publish, and then builds a fresh consumer
// module against it. The consumer requires the project's module at the tag
// with a replace onto the export, so it tests exactly the published tree and
// fetches nothing of this project from the network. Its program names the
// public API that go-trusted-platform consumes (compile-only where a call
// needs root or a block device) and generates a recovery key, which runs
// unprivileged. go mod tidy, go build and go vet run in the consumer with
// -mod=mod and GOWORK=off, then the built program runs.
//
// With -assets DIR it also checks the release assets release.yml attaches
// to the tag, downloaded into DIR beforehand (it downloads nothing): every
// line of DIR/checksums.txt matches its file, both binaries
// (luks-TAG-linux-amd64 and luks-TAG-linux-arm64) are listed, and, on a
// linux/amd64 host, the amd64 binary's version subcommand names the tag.
//
// Every failure is reported, each with its output, and the command exits 1. A
// failed go mod tidy or go build skips the consumer steps after it. A tag that
// does not exist, an export that cannot be made, read or turned into a
// consumer module, also exits 1, and ends the check before the assets are
// read. A malformed command line exits 2. The temporary directories are
// removed in every case.
package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/jeremyhahn/go-luks2/test/internal/gomod"
	"github.com/jeremyhahn/go-luks2/test/internal/labstrings"
)

// tailLines bounds the command output a failure report carries.
const tailLines = 40

// maxEntryBytes bounds one regular file extracted from the tag's export,
// far above any real entry, so a crafted archive cannot fill the disk.
const maxEntryBytes = 512 << 20

// consumerModule is the consumer's own module path.
const consumerModule = "example.com/consumercheck"

// consumerBinary is the built consumer, run from the consumer directory.
const consumerBinary = "./consumer"

// consumerProgram is the consumer's main package. The method expressions
// are compile-only: each needs root or a block device to call.
const consumerProgram = `// Package main is a consumer of the released library, built by consumercheck.
package main

import (
	"fmt"
	"os"

	"github.com/jeremyhahn/go-luks2/pkg/keyprovider"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// The go-trusted-platform seam. Compile-only: each call needs root or a
// block device.
var (
	_ = (*luks2.Volume).AddKeyslot
	_ = (*luks2.Volume).Enroll
	_ = (*luks2.Volume).UnlockWithProvider
	_ = (*luks2.Volume).AddRecoveryKey
	_ = (*luks2.Volume).RemoveKeyslot
	_ = (*luks2.Volume).ChangeKeyslot
	_ = (*luks2.Volume).MigrateToFIPS
	_ = (*luks2.Volume).Unlock
	_ = keyprovider.NewFIDO2
	_ = keyprovider.NewCommand

	_ luks2.KeyProvider = (*keyprovider.FIDO2)(nil)
	_ luks2.KeyProvider = (*keyprovider.Command)(nil)
)

func main() {
	rk, err := luks2.NewRecoveryKey()
	if err != nil {
		fmt.Fprintln(os.Stderr, "NewRecoveryKey:", err)
		os.Exit(1)
	}
	format := rk.Format()
	rk.Destroy()
	fmt.Printf("NewRecoveryKey: ok (%v)\n", format)
}
`

var versionTag = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$`)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return checker{exec: systemExec, stdout: stdout, goos: runtime.GOOS, goarch: runtime.GOARCH}.main(args, stderr)
}

// execFunc runs argv in dir. With combined it returns stdout and stderr
// together; without, stdout alone, and stderr goes into the error.
type execFunc func(dir string, combined bool, argv ...string) ([]byte, error)

// checker is the check with its process runner and its temporary directory
// parent ("" for the system's).
type checker struct {
	exec   execFunc
	tmp    string
	stdout io.Writer
	// goos and goarch are the host's: the release binary's version runs
	// only on linux/amd64.
	goos, goarch string
}

func (c checker) main(args []string, stderr io.Writer) int {
	const usage = "usage: consumercheck [-assets DIR] [vX.Y.Z[-pre]]"
	flags := flag.NewFlagSet("consumercheck", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	assets := flags.String("assets", "", "directory holding the tag's release assets (binaries and checksums.txt)")
	var tag string
	err := flags.Parse(args)
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrUsage, err)
	} else {
		tag, err = parseArgs(flags.Args())
	}
	if err != nil {
		fmt.Fprintf(stderr, "consumercheck: %v\n%s\n", err, usage)
		return 2
	}
	if err := c.check(tag, *assets); err != nil {
		fmt.Fprintf(stderr, "consumercheck: %v\n", err)
		return 1
	}
	return 0
}

// parseArgs returns the tag named on the command line, or "" for the newest.
func parseArgs(args []string) (string, error) {
	switch len(args) {
	case 0:
		return "", nil
	case 1:
		tag := strings.TrimSpace(args[0])
		if tag == "" {
			return "", nil
		}
		if !versionTag.MatchString(tag) {
			return "", fmt.Errorf("%w: %q is not a version tag vX.Y.Z[-pre]", ErrUsage, tag)
		}
		return tag, nil
	default:
		return "", fmt.Errorf("%w: one tag at most, got %d arguments", ErrUsage, len(args))
	}
}

// newestTag returns the first version tag of a newest-first listing.
func newestTag(listing string) (string, error) {
	for _, line := range strings.Split(listing, "\n") {
		if tag := strings.TrimSpace(line); versionTag.MatchString(tag) {
			return tag, nil
		}
	}
	return "", ErrNoTag
}

func (c checker) check(tag, assets string) error {
	root, err := c.git(".", "rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	root = strings.TrimSpace(root)
	if tag == "" {
		listing, err := c.git(root, "-c", "versionsort.suffix=-", "tag", "--list", "v*", "--sort=-v:refname")
		if err != nil {
			return err
		}
		if tag, err = newestTag(listing); err != nil {
			return err
		}
	}
	if _, err := c.git(root, "rev-parse", "--verify", "--quiet", "refs/tags/"+tag); err != nil {
		return &StepError{Step: "tag " + tag, Err: fmt.Errorf("%w: no such tag", ErrUsage)}
	}
	fmt.Fprintf(c.stdout, "consumer check of %s\n", tag)

	exportDir, err := c.tempDirOutside(root, "consumercheck-export-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(exportDir)
	consumerDir, err := c.tempDirOutside(root, "consumercheck-consumer-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(consumerDir)

	archive, err := c.exec(root, false, "git", "-C", root, "archive", "--format=tar", tag)
	if err != nil {
		return &StepError{Step: "git archive " + tag, Err: err}
	}
	entries, err := extract(bytes.NewReader(archive), exportDir)
	if err != nil {
		return &StepError{Step: "extract export", Err: err}
	}
	fmt.Fprintf(c.stdout, "export: %d paths\n", len(entries))

	var failures []error
	if found := strippedAtPublish(entries); len(found) > 0 {
		lines := make([]string, len(found))
		for i, f := range found {
			lines[i] = f.String()
		}
		failures = append(failures, &StepError{
			Step:   "published tree",
			Output: strings.Join(lines, "\n"),
			Err:    fmt.Errorf("%d path(s) the releasability gate strips at publish", len(found)),
		})
	} else {
		fmt.Fprintln(c.stdout, "ok: the export holds no path stripped at publish")
	}
	failed := func(step string, err error) error {
		failures = append(failures, &StepError{Step: step, Err: err})
		return fmt.Errorf("%w: %s\n%w", ErrCheckFailed, tag, errors.Join(failures...))
	}

	goMod, err := readIn(exportDir, "go.mod")
	if err != nil {
		return failed("export go.mod", err)
	}
	module, goVersion, err := moduleInfo(goMod)
	if err != nil {
		return failed("export go.mod", err)
	}
	if err := writeConsumer(consumerDir, module, goVersion, tag, exportDir); err != nil {
		return failed("write consumer", err)
	}

	bin := filepath.Join(consumerDir, consumerBinary)
	steps := []struct {
		name  string
		argv  []string
		fatal bool // a failure leaves nothing for the steps after it
	}{
		{"go mod tidy", []string{"go", "mod", "tidy"}, true},
		{"go build -mod=mod ./...", []string{"go", "build", "-mod=mod", "-o", bin, "./..."}, true},
		{"go vet -mod=mod ./...", []string{"go", "vet", "-mod=mod", "./..."}, false},
		{"run consumer", []string{consumerBinary}, false},
	}
	for _, step := range steps {
		out, err := c.exec(consumerDir, true, step.argv...)
		if err != nil {
			failures = append(failures, &StepError{Step: step.name, Output: tail(string(out), tailLines), Err: err})
			if step.fatal {
				break
			}
			continue
		}
		fmt.Fprintf(c.stdout, "ok: %s\n", step.name)
	}
	if assets != "" {
		failures = append(failures, c.checkAssets(assets, tag)...)
	}
	if len(failures) > 0 {
		return fmt.Errorf("%w: %s\n%w", ErrCheckFailed, tag, errors.Join(failures...))
	}
	fmt.Fprintf(c.stdout, "PASS: consumer check of %s\n", tag)
	return nil
}

// strippedAtPublish lists the export's paths the releasability gate strips.
func strippedAtPublish(entries []labstrings.Entry) []labstrings.FileFinding {
	return labstrings.StripAtPublish(entries, labstrings.DefaultStripAtPublish)
}

// readIn reads name through an os.Root on dir, so the read cannot leave dir.
func readIn(dir, name string) (_ []byte, rerr error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { rerr = errors.Join(rerr, root.Close()) }()
	return root.ReadFile(name)
}

// moduleInfo reads the module path and go version of a go.mod.
func moduleInfo(data []byte) (module, goVersion string, err error) {
	module, goVersion = gomod.Parse(data)
	if module == "" || goVersion == "" {
		return "", "", fmt.Errorf("%w: needs a module line and a go line", ErrBadModule)
	}
	return module, goVersion, nil
}

// consumerGoMod is the consumer's go.mod: the project at the tag, replaced by
// the export.
func consumerGoMod(module, goVersion, tag, exportDir string) string {
	return fmt.Sprintf("module %s\n\ngo %s\n\nrequire %s %s\n\nreplace %s %s => %s\n",
		consumerModule, goVersion, module, tag, module, tag, exportDir)
}

func writeConsumer(dir, module, goVersion, tag, exportDir string) error {
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(consumerGoMod(module, goVersion, tag, exportDir)), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "main.go"), []byte(consumerProgram), 0o600)
}

// outside reports whether dir lies outside root.
func outside(root, dir string) bool {
	rel, err := filepath.Rel(root, dir)
	if err != nil {
		return true
	}
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (c checker) tempDirOutside(root, pattern string) (string, error) {
	dir, err := os.MkdirTemp(c.tmp, pattern)
	if err != nil {
		return "", err
	}
	realRoot, rerr := filepath.EvalSymlinks(root)
	realDir, derr := filepath.EvalSymlinks(dir)
	if rerr != nil || derr != nil || !outside(realRoot, realDir) {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("%w: %s (set TMPDIR elsewhere)", ErrInsideRepo, dir)
	}
	return dir, nil
}

// safeName cleans an archive entry name, refusing one that leaves the export.
func safeName(name string) (string, error) {
	clean := path.Clean(name)
	if clean == "." || path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("%w: %q", ErrUnsafePath, name)
	}
	return clean, nil
}

// extract writes a git archive tar into dir and returns its file and symlink
// entries. After an error dir keeps what was already written.
func extract(r io.Reader, dir string) (_ []labstrings.Entry, rerr error) {
	// Every write goes through root, so an entry name or a symlink that
	// would leave dir fails by construction, on top of the name checks.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { rerr = errors.Join(rerr, root.Close()) }()
	var entries []labstrings.Entry
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return entries, nil
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name, err := safeName(hdr.Name)
		if err != nil {
			return nil, err
		}
		target := filepath.FromSlash(name)
		parent := filepath.FromSlash(path.Dir(name))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(target, 0o750); err != nil {
				return nil, err
			}
		case tar.TypeReg:
			if err := root.MkdirAll(parent, 0o750); err != nil {
				return nil, err
			}
			f, err := root.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode&0o755)|0o600)
			if err != nil {
				return nil, err
			}
			n, cerr := io.CopyN(f, tr, maxEntryBytes+1)
			if errors.Is(cerr, io.EOF) {
				cerr = nil
			}
			if cerr == nil && n > maxEntryBytes {
				cerr = fmt.Errorf("archive entry %q exceeds %d bytes", name, int64(maxEntryBytes))
			}
			if err := errors.Join(cerr, f.Close()); err != nil {
				return nil, err
			}
			entries = append(entries, labstrings.Entry{Path: name, Kind: labstrings.KindFile})
		case tar.TypeSymlink:
			if err := safeLink(name, hdr.Linkname); err != nil {
				return nil, err
			}
			if err := root.MkdirAll(parent, 0o750); err != nil {
				return nil, err
			}
			if err := root.Symlink(hdr.Linkname, target); err != nil {
				return nil, err
			}
			entries = append(entries, labstrings.Entry{Path: name, Kind: labstrings.KindSymlink})
		default:
			return nil, fmt.Errorf("%w: %q has tar type %q", ErrUnsafePath, hdr.Name, hdr.Typeflag)
		}
	}
}

// safeLink refuses a symlink entry name -> link whose target is absolute or,
// resolved against the entry's directory, leaves the export.
func safeLink(name, link string) error {
	if link == "" || path.IsAbs(link) || filepath.IsAbs(link) {
		return fmt.Errorf("%w: %q links to %q", ErrUnsafePath, name, link)
	}
	resolved := path.Clean(path.Join(path.Dir(name), link))
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		return fmt.Errorf("%w: %q links to %q", ErrUnsafePath, name, link)
	}
	return nil
}

// tail returns the last n lines of s.
func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// consumerEnv is the environment of the consumer's go commands: no workspace,
// module resolution allowed to update go.mod.
func consumerEnv() []string {
	return append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod")
}

// systemExec runs argv as a process in dir with the consumer environment.
func systemExec(dir string, combined bool, argv ...string) ([]byte, error) {
	cmd, err := command(argv)
	if err != nil {
		return nil, err
	}
	cmd.Dir = dir
	cmd.Env = consumerEnv()
	if combined {
		return cmd.CombinedOutput()
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// command maps argv onto the programs consumercheck runs, so the program
// of every process is a constant and never a value read at run time.
func command(argv []string) (*exec.Cmd, error) {
	if len(argv) == 0 {
		return nil, fmt.Errorf("%w: empty command", ErrUnknownProgram)
	}
	return programCommand(argv[0], argv[1:])
}

// programCommand starts program with args, for the programs consumercheck
// runs only.
func programCommand(program string, args []string) (*exec.Cmd, error) {
	var cmd *exec.Cmd
	switch program {
	case "git":
		cmd = exec.Command("git")
	case "go":
		cmd = exec.Command("go")
	case consumerBinary:
		cmd = exec.Command(consumerBinary)
	case releaseProgram:
		cmd = exec.Command(releaseProgram)
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnknownProgram, program)
	}
	// The arguments are data for the fixed program: no shell reads them.
	cmd.Args = append(cmd.Args, args...)
	return cmd, nil
}

// git runs git in dir and returns its standard output.
func (c checker) git(dir string, args ...string) (string, error) {
	out, err := c.exec(dir, false, append([]string{"git", "-C", dir}, args...)...)
	if err != nil {
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return string(out), nil
}
