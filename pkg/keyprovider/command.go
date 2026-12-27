// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package keyprovider

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/internal/clock"
	"github.com/jeremyhahn/go-luks2/internal/command"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/secret"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// maxHelperOutput bounds how much helper stdout is read into locked memory.
const maxHelperOutput = 64 << 10

// maxHelperStderr bounds how much helper stderr is kept for the error message.
const maxHelperStderr = 4 << 10

// expiredDeadline is a read deadline already in the past: setting it makes a
// blocked read return at once, without consulting a clock.
var expiredDeadline = time.Unix(1, 0)

// Command runs a program and takes its standard output as the credential.
//
// # Where the output goes
//
// The helper's stdout is read DIRECTLY INTO LOCKED MEMORY -- the pipe is
// drained into the pages of an enclave rather than into a heap buffer that
// io.Copy would have to be trusted to release. Material that touches the
// ordinary heap can be swapped or core-dumped before anything gets a chance
// to wipe it.
//
// # Line, and the trailing newline
//
// WithLine selects which 1-based line of stdout is the credential, and the
// line TERMINATOR IS NOT PART OF IT. That is what the helper protocols need:
// fido2-assert writes five newline-separated fields and the secret is the
// fifth.
//
// Line 0 (the default) takes the whole of stdout VERBATIM, newline and all.
// That is deliberate and matches `cryptsetup --key-file`: a helper that emits
// a passphrase controls its own bytes, and silently trimming them is the
// classic way a credential works one way and not the other.
type Command struct {
	path  string
	args  []string
	stdin []byte
	line  int
	env   []string
	token luks2.Token

	sys commandSys
}

// commandSys is this package's seam: the production environment a Command
// runs its helper with, read once at construction (no package-level mutable vars).
type commandSys struct {
	// env is the helper's fixed base environment; it does not inherit this process's.
	env []string

	// waitDelay bounds how long a helper's output is waited for once the
	// helper itself has exited, or after ctx ends and it has been killed.
	waitDelay time.Duration

	// clock is where the post-exit wait gets its timer, so a test can
	// shorten it without a real sleep.
	clock clock.Clock
}

func defaultCommandSys() commandSys {
	return commandSys{
		env:       command.System().Env,
		waitDelay: 2 * time.Second,
		clock:     clock.System{},
	}
}

// CommandOption configures a Command at construction.
type CommandOption func(*Command)

// WithArgs sets the helper's arguments, not including the program name.
func WithArgs(args ...string) CommandOption {
	return func(c *Command) { c.args = append([]string(nil), args...) }
}

// WithStdin sets what is fed to the helper. The FIDO2 protocols pass their
// parameters this way.
//
// Stdin is for NON-SECRET helper input only. The bytes are copied into
// ordinary memory that is never wiped, so a credential passed through it would
// sit in an unwipeable buffer (internal/secret/doc.go lists this boundary).
func WithStdin(b []byte) CommandOption {
	return func(c *Command) { c.stdin = append([]byte(nil), b...) }
}

// WithLine sets the 1-based line of stdout to take. 0, the default, takes
// all of it.
func WithLine(n int) CommandOption {
	return func(c *Command) { c.line = n }
}

// WithEnv sets extra environment for the helper, as NAME=value entries,
// added to the fixed base environment every Command runs with.
func WithEnv(kv ...string) CommandOption {
	return func(c *Command) { c.env = append([]string(nil), kv...) }
}

// WithToken sets the token to record for this credential.
func WithToken(t luks2.Token) CommandOption {
	return func(c *Command) { c.token = t }
}

// NewCommand builds a Command that runs path, an ABSOLUTE path to the helper
// binary.
//
// A relative or bare name is refused rather than searched for on PATH: an
// unlock credential must not depend on the environment of whoever happened to
// invoke the process. Each Passphrase checks path as internal/command checks a
// system tool before running it, and refuses, with ErrHelperFailed, a helper
// that anyone but root or this process's user could have replaced, or that is
// reached through a directory or symlink that could have been; the helper then
// runs from the descriptor that was checked, not from path again.
func NewCommand(path string, opts ...CommandOption) (*Command, error) {
	const op = "NewCommand"
	if path == "" {
		return nil, errAt(op, path, &errs.Error{Kind: ErrInvalidArgument, Detail: "no helper command configured"})
	}
	if !filepath.IsAbs(path) {
		return nil, errAt(op, path, &errs.Error{Kind: ErrInvalidArgument, Detail: "helper path is not absolute"})
	}

	c := &Command{path: path, sys: defaultCommandSys()}
	for _, opt := range opts {
		opt(c)
	}
	if c.line < 0 {
		return nil, errAt(op, path, &errs.Error{Kind: ErrInvalidArgument, Detail: fmt.Sprintf("line %d is not a line number", c.line)})
	}
	return c, nil
}

var _ luks2.KeyProvider = (*Command)(nil)

// Token returns the metadata for this credential, or the zero Token (empty
// Type) for an anonymous one, per luks2.KeyProvider, which returns a Token
// by value rather than a *Token.
func (p *Command) Token() luks2.Token { return p.token }

// Passphrase runs the command and returns the selected output in protected
// memory.
func (p *Command) Passphrase(ctx context.Context) (enclave.ByteAccess, error) {
	const op = "Command.Passphrase"

	out, n, err := p.run(ctx)
	if err != nil {
		return nil, errAt(op, p.path, err)
	}
	defer secret.System().Release(out)

	credential, err := p.selectLine(out, n)
	if err != nil {
		return nil, errAt(op, p.path, err)
	}
	return credential, nil
}

// helperExit is how a helper ended, and the timer started as it did: it
// bounds every wait for output a process the helper started still holds.
type helperExit struct {
	err     error // nil when the helper exited 0
	expired clock.Timer
}

// run executes the helper and returns its stdout in locked memory with the byte count, reading an os.Pipe whose deadline follows ctx.
func (p *Command) run(ctx context.Context) (enclave.ByteAccess, int, error) {
	const op = "helper output"
	custody := secret.System()

	// The helper gets system-tool trust checks and runs from the checked descriptor.
	prog, err := command.Open(p.path)
	if err != nil {
		return nil, 0, &errs.Error{Kind: ErrHelperFailed, Detail: "the helper is not trusted", Err: err}
	}
	defer func() { _ = prog.Close() }()
	cmd := prog.Cmd(ctx, p.args...)
	cmd.Env = append(append([]string(nil), p.sys.env...), p.env...)
	cmd.WaitDelay = p.sys.waitDelay
	if len(p.stdin) > 0 {
		cmd.Stdin = bytes.NewReader(p.stdin)
	}

	stdout, stdoutWrite, err := os.Pipe()
	if err != nil {
		return nil, 0, &errs.Error{Kind: errs.ErrIO, Detail: op, Err: err}
	}
	defer func() { _ = stdout.Close(); _ = stdoutWrite.Close() }()
	cmd.Stdout = stdoutWrite

	// A pipe of our own, not a writer: cmd.Wait would wait for the copy to a
	// writer, and so for any process that still holds stderr.
	stderr, stderrWrite, err := os.Pipe()
	if err != nil {
		return nil, 0, &errs.Error{Kind: errs.ErrIO, Detail: op, Err: err}
	}
	defer func() { _ = stderr.Close(); _ = stderrWrite.Close() }()
	cmd.Stderr = stderrWrite

	buf, err := custody.New(op, maxHelperOutput)
	if err != nil {
		return nil, 0, err
	}

	startErr := cmd.Start()
	// The child has its own copies now; these must go, or the reads below
	// never see end-of-file.
	_ = stdoutWrite.Close()
	_ = stderrWrite.Close()
	if startErr != nil {
		custody.Release(buf)
		return nil, 0, &HelperError{Path: p.path, ExitCode: -1, Kind: ErrHelperFailed, Err: startErr}
	}

	var diagnostics bytes.Buffer // read only once copied is closed
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		_, _ = io.Copy(&limitedWriter{w: &diagnostics, remaining: maxHelperStderr}, stderr)
	}()

	exited := make(chan helperExit, 1)
	go func() {
		err := cmd.Wait()
		if errors.Is(err, exec.ErrWaitDelay) {
			err = nil // the helper exited 0; only its unread stdin was cut
		}
		exited <- helperExit{err: err, expired: p.sys.clock.NewTimer(p.sys.waitDelay)}
	}()
	stop := make(chan struct{})
	watched := make(chan struct{})
	var cut, cutAfterExit bool
	go func() {
		defer close(watched)
		select {
		case <-ctx.Done():
			cut = true
		case <-stop:
			return
		case exit := <-exited:
			exited <- exit // put back for the reader of the result
			select {
			case <-stop:
				return
			case <-ctx.Done():
				cut = true
			case <-exit.expired.C():
				cut, cutAfterExit = true, true
			}
		}
		_ = stdout.SetReadDeadline(expiredDeadline)
	}()

	// Drain inside the borrow; an overlong read is an error, never truncated.
	var n int
	readErr := secret.Borrow(op, buf, func(dst []byte) error {
		var err error
		n, err = readFullish(stdout, dst)
		return err
	})
	close(stop)
	<-watched

	// Kill a helper that overran or still holds the pipe; nothing else would end it.
	if readErr != nil {
		_ = stdout.Close() // a writer still blocked on the pipe gets EPIPE
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
	exit := <-exited
	defer exit.expired.Stop()

	// Only a failure needs the rest of stderr, and only for what is left of
	// the wait after the exit; a cut read has used that up.
	if exit.err != nil && readErr == nil && !cut {
		select {
		case <-copied:
		case <-ctx.Done():
		case <-exit.expired.C():
		}
	}
	_ = stderr.SetReadDeadline(expiredDeadline)
	<-copied

	switch {
	case cut && ctx.Err() != nil:
		custody.Release(buf)
		return nil, 0, &errs.Error{Kind: ctx.Err(), Detail: p.path + " did not finish", Err: ctx.Err()}
	case cutAfterExit && exit.err == nil:
		custody.Release(buf)
		return nil, 0, &errs.Error{Kind: ErrHelperOutput,
			Detail: p.path + " exited, but its output was still held open by a process it started"}
	case readErr != nil && !cutAfterExit:
		custody.Release(buf)
		return nil, 0, readErr
	case exit.err != nil:
		custody.Release(buf)
		failed := &HelperError{
			Path:     p.path,
			ExitCode: exitCodeOf(exit.err),
			Stderr:   diagnostics.String(),
			Kind:     ErrHelperFailed,
			Err:      exit.err,
		}
		// The helper can die of ctx ending before the watcher above sees Done.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, 0, &errs.Error{Kind: ctxErr, Detail: p.path + " did not finish", Err: failed}
		}
		return nil, 0, failed
	}

	return buf, n, nil
}

// selectLine narrows the helper's output to the configured line, copying it
// into an enclave of exactly the right size.
func (p *Command) selectLine(out enclave.ByteAccess, n int) (enclave.ByteAccess, error) {
	const op = "helper credential"
	custody := secret.System()

	var credential enclave.ByteAccess
	err := secret.Borrow(op, out, func(all []byte) error {
		body := all[:n]
		if p.line > 0 {
			line, ok := nthLine(body, p.line)
			if !ok {
				return &errs.Error{
					Kind: ErrHelperOutput,
					Detail: fmt.Sprintf("%s wrote %d line(s), and the credential is on line %d",
						p.path, countLines(body), p.line),
				}
			}
			body = line
		}
		if len(body) == 0 {
			return &errs.Error{
				Kind:   ErrHelperOutput,
				Detail: fmt.Sprintf("%s produced an empty credential", p.path),
			}
		}

		var err error
		credential, err = custody.Clone(op, body)
		return err
	})
	if err != nil {
		return nil, err
	}

	return credential, nil
}

// readFullish fills dst from r and reports how much arrived, refusing output
// that does not fit rather than truncating it.
func readFullish(r io.Reader, dst []byte) (int, error) {
	n, err := io.ReadFull(r, dst)
	switch {
	case err == nil:
		// dst filled exactly. There may be more behind it, and a credential
		// cut at an arbitrary boundary is the failure this refuses.
		extra := make([]byte, 1)
		if _, peekErr := r.Read(extra); peekErr == nil {
			return 0, &errs.Error{
				Kind:   ErrHelperOutput,
				Detail: fmt.Sprintf("more than %d bytes of output", len(dst)),
			}
		}
		return n, nil
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return n, nil
	default:
		return 0, err
	}
}

// nthLine returns the 1-based nth line of b without its \n or \r\n terminator.
func nthLine(b []byte, n int) ([]byte, bool) {
	for i := 1; ; i++ {
		idx := bytes.IndexByte(b, '\n')
		var line []byte
		if idx < 0 {
			line, b = b, nil
		} else {
			line, b = b[:idx], b[idx+1:]
		}
		if i == n {
			return bytes.TrimSuffix(line, []byte("\r")), true
		}
		if idx < 0 {
			return nil, false
		}
	}
}

// countLines reports how many lines b holds, for error messages only.
func countLines(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	n := bytes.Count(b, []byte("\n"))
	if !bytes.HasSuffix(b, []byte("\n")) {
		n++
	}
	return n
}

// exitCodeOf extracts a process exit status, or -1 when the failure was not
// one.
func exitCodeOf(err error) int {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

// limitedWriter keeps the first n bytes written to it and discards the rest,
// so a helper's diagnostics cannot grow this process without bound.
type limitedWriter struct {
	w         io.Writer
	remaining int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.remaining <= 0 {
		return len(p), nil
	}
	keep := p
	if len(keep) > l.remaining {
		keep = keep[:l.remaining]
	}
	n, err := l.w.Write(keep)
	l.remaining -= n
	if err != nil {
		return n, err
	}
	return len(p), nil
}
