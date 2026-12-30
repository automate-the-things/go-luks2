// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package keyprovider

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/internal/clock"
	"github.com/jeremyhahn/go-luks2/internal/command"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// Tests for the helper's environment, helpers whose output outlives them, and the FIDO2 device and requirement round trip.

// TestCommandGivesTheHelperAMinimalEnvironment: the helper gets internal/command.System plus WithEnv, nothing else.
func TestCommandGivesTheHelperAMinimalEnvironment(t *testing.T) {
	t.Setenv("LUKS2_TEST_INHERITED", "inherited")

	path := filepath.Join(privateDir(t), "env")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n/usr/bin/env\n"), 0o700); err != nil { // #nosec G306 -- an executable test fixture under t.TempDir()
		t.Fatal(err)
	}
	p, err := NewCommand(path, WithLine(0), WithEnv("FIDO_DEBUG=1"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := p.Passphrase(context.Background())
	if err != nil {
		t.Fatalf("Passphrase() = %v", err)
	}
	defer mustDestroy(t, out)

	got := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(openSecret(t, out))), "\n") {
		got[line] = true
	}
	want := map[string]bool{"FIDO_DEBUG=1": true}
	for _, e := range command.System().Env {
		want[e] = true
	}
	// sh may export PWD, SHLVL and _ itself.
	for line := range got {
		name, _, _ := strings.Cut(line, "=")
		if want[line] || name == "PWD" || name == "SHLVL" || name == "_" || name == "OLDPWD" {
			continue
		}
		t.Errorf("the helper inherited %q", line)
	}
	for line := range want {
		if !got[line] {
			t.Errorf("the helper's environment lacks %q", line)
		}
	}
}

// lingeringHelper writes a helper that starts a process outliving it, prints
// a credential, signals on the returned FIFO and then runs the shell command
// then, if any. The process it leaves behind holds the helper's stdout and
// stderr, less what the shell redirections in redirect take away.
func lingeringHelper(t *testing.T, redirect, then string) (path, fifo string) {
	t.Helper()
	dir := privateDir(t)
	pidFile := filepath.Join(dir, "grandchild.pid")
	fifo = filepath.Join(dir, "started")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, "lingering")
	script := "#!/bin/sh\nsleep 20 " + redirect + " &\necho $! > " + shellQuote(pidFile) +
		"\necho the-credential\necho started > " + shellQuote(fifo) + "\n" + then + "\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil { // #nosec G306 -- an executable test fixture under t.TempDir()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if b, err := os.ReadFile(pidFile); err == nil { // #nosec G304 -- under t.TempDir()
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	return path, fifo
}

// awaitStarted blocks until the helper has written its credential.
func awaitStarted(t *testing.T, fifo string) {
	t.Helper()
	// Opening the FIFO read-write never blocks, so the read below honors a deadline.
	f, err := os.OpenFile(fifo, os.O_RDWR, 0) // #nosec G304 -- under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := f.SetReadDeadline(time.Now().Add(helperStartBound)); err != nil {
		t.Fatal(err)
	}
	var got []byte
	buf := make([]byte, 64)
	for !strings.Contains(string(got), "\n") {
		n, err := f.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			t.Fatalf("the helper did not write \"started\" to %s within %v: got %q, %v", fifo, helperStartBound, got, err)
		}
	}
	if strings.TrimSpace(string(got)) != "started" {
		t.Fatalf("the helper did not start: %q", got)
	}
}

// helperStartBound is how long awaitStarted waits for a helper to start.
const helperStartBound = 30 * time.Second

// TestCommandEndsWhenItsContextDoes: a helper still waiting when ctx ends returns the context's error.
func TestCommandEndsWhenItsContextDoes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	path, fifo := lingeringHelper(t, "", "exec sleep 20")
	p, err := NewCommand(path, WithLine(1))
	if err != nil {
		t.Fatal(err)
	}
	p.sys.waitDelay = time.Hour // not package state: this Command's own seam

	done := make(chan error, 1)
	go func() {
		credential, err := p.Passphrase(ctx)
		if credential != nil {
			_ = credential.Destroy()
		}
		done <- err
	}()
	awaitStarted(t, fifo)
	cancel()

	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Passphrase() after cancel = %v, want context.Canceled", err)
	}
	// The process holding the output has to be running still, or the call
	// waited for it.
	pid, err := strconv.Atoi(strings.TrimSpace(readFixture(t, filepath.Join(filepath.Dir(path), "grandchild.pid"))))
	if err != nil {
		t.Fatal(err)
	}
	if stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat")); err != nil || strings.Contains(string(stat), ") Z ") { // #nosec G304 -- a /proc path
		t.Errorf("Passphrase() outlasted the process holding the helper's output: %q, %v", stat, err)
	}
}

// TestCommandStopsWaitingForAnExitedHelpersOutput is D6 with no deadline in
// ctx at all -- what an unattended unlock at boot passes. The helper
// exited; a process it started still holds the pipe; the read is cut off
// after sys.waitDelay and refused, not trusted. (A regression returns the
// credential once the grandchild exits, and fails.)
func TestCommandStopsWaitingForAnExitedHelpersOutput(t *testing.T) {
	path, fifo := lingeringHelper(t, "", "")
	p, err := NewCommand(path, WithLine(1))
	if err != nil {
		t.Fatal(err)
	}
	p.sys.waitDelay = time.Millisecond

	done := make(chan error, 1)
	go func() {
		credential, err := p.Passphrase(context.Background())
		if credential != nil {
			_ = credential.Destroy()
		}
		done <- err
	}()
	awaitStarted(t, fifo)

	if err := <-done; !errors.Is(err, ErrHelperOutput) || !strings.Contains(err.Error(), "still held open") {
		t.Fatalf("Passphrase() = %v, want ErrHelperOutput naming the held pipe", err)
	}
}

// runLingering runs p, whose helper came from lingeringHelper, and returns
// the credential's bytes or the error.
func runLingering(t *testing.T, p *Command, fifo string) (string, error) {
	t.Helper()
	type result struct {
		credential enclave.ByteAccess
		err        error
	}
	done := make(chan result, 1)
	go func() {
		credential, err := p.Passphrase(context.Background())
		done <- result{credential, err}
	}()
	awaitStarted(t, fifo)

	got := <-done
	if got.err != nil {
		return "", got.err
	}
	defer mustDestroy(t, got.credential)
	return string(openSecret(t, got.credential)), nil
}

// TestCommandKeepsTheOutputOfAHelperWhoseChildHoldsStderr: stdout reached
// end-of-file and the helper exited 0, so the credential is good whatever
// still holds stderr.
func TestCommandKeepsTheOutputOfAHelperWhoseChildHoldsStderr(t *testing.T) {
	path, fifo := lingeringHelper(t, ">/dev/null", "")
	p, err := NewCommand(path, WithLine(1))
	if err != nil {
		t.Fatal(err)
	}
	got, err := runLingering(t, p, fifo)
	if err != nil || got != "the-credential" {
		t.Fatalf("Passphrase() = %q, %v, want the credential", got, err)
	}
}

// TestCommandWaitsOnceForAnExitedHelpersOutput: the read is cut one
// waitDelay after the helper exits, whether or not stderr is held too. The
// fake clock makes that wait instant, so a second, real one would outlast
// the process holding the pipe and return the credential.
func TestCommandWaitsOnceForAnExitedHelpersOutput(t *testing.T) {
	for name, redirect := range map[string]string{
		"stdout held":            "2>/dev/null",
		"stdout and stderr held": "",
	} {
		t.Run(name, func(t *testing.T) {
			path, fifo := lingeringHelper(t, redirect, "")
			p, err := NewCommand(path, WithLine(1))
			if err != nil {
				t.Fatal(err)
			}
			fake := clock.NewFake(t)
			p.sys.clock = fake
			p.sys.waitDelay = time.Hour

			_, err = runLingering(t, p, fifo)
			if !errors.Is(err, ErrHelperOutput) || !strings.Contains(err.Error(), "still held open") {
				t.Fatalf("Passphrase() = %v, want ErrHelperOutput naming the held pipe", err)
			}
			if waited := fake.Now().Sub(clock.NewFake(t).Now()); waited != time.Hour {
				t.Errorf("waited %v after the helper exited, want one waitDelay of %v", waited, time.Hour)
			}
		})
	}
}

// TestCommandReportsAFailedHelperWhoseChildHoldsItsOutput: a helper that
// failed is reported as failed, with its exit code and the stderr read so
// far, whatever its child holds.
func TestCommandReportsAFailedHelperWhoseChildHoldsItsOutput(t *testing.T) {
	// More stderr than a pipe holds (64 KiB): by the time the helper exits,
	// the start of it has certainly been read.
	const fail = "echo the-reason >&2; head -c 262144 /dev/zero >&2; exit 3"
	for name, redirect := range map[string]string{
		"stdout held":            "2>/dev/null",
		"stderr held":            ">/dev/null",
		"stdout and stderr held": "",
	} {
		t.Run(name, func(t *testing.T) {
			path, fifo := lingeringHelper(t, redirect, fail)
			p, err := NewCommand(path, WithLine(1))
			if err != nil {
				t.Fatal(err)
			}
			p.sys.clock = clock.NewFake(t)
			p.sys.waitDelay = time.Hour

			_, err = runLingering(t, p, fifo)
			var he *HelperError
			if !errors.As(err, &he) || !errors.Is(err, ErrHelperFailed) {
				t.Fatalf("Passphrase() = %v, want a *HelperError matching ErrHelperFailed", err)
			}
			if he.ExitCode != 3 || !strings.HasPrefix(he.Stderr, "the-reason\n") {
				t.Errorf("HelperError has exit code %d and stderr %.20q, want 3 and the helper's reason", he.ExitCode, he.Stderr)
			}
		})
	}
}

// TestCommandKeepsTheOutputOfAHelperThatLeftItsStdinUnread: os/exec reports
// input it could not deliver as an error of a helper that exited 0.
func TestCommandKeepsTheOutputOfAHelperThatLeftItsStdinUnread(t *testing.T) {
	// The shell gives a background process /dev/null for stdin, so the child
	// holds the pipe on descriptor 3. The input is more than a pipe holds.
	path, fifo := lingeringHelper(t, "3<&0 >/dev/null 2>&1", "")
	script := strings.Replace(readFixture(t, path), "sleep 20 3<&0", "exec 3<&0\nsleep 20", 1)
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil { // #nosec G306 -- an executable test fixture under t.TempDir()
		t.Fatal(err)
	}
	p, err := NewCommand(path, WithLine(1), WithStdin(make([]byte, 1<<20)))
	if err != nil {
		t.Fatal(err)
	}
	got, err := runLingering(t, p, fifo)
	if err != nil || got != "the-credential" {
		t.Fatalf("Passphrase() = %q, %v, want the credential", got, err)
	}
}

// TestFIDO2HelpersRequireADeviceAndEndTheirOptions is #246 D7: an empty
// device went to the helper as an empty-string argument, and a device was
// not separated from the options, so a name starting with "-" was parsed as
// one.
func TestFIDO2HelpersRequireADeviceAndEndTheirOptions(t *testing.T) {
	params := fido2TestParams(t)
	if _, err := NewFIDO2(params); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("NewFIDO2 with no device = %v, want ErrNoDevice", err)
	}
	if _, err := NewFIDO2Credential(context.Background(), FIDO2CredentialParams{}); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("NewFIDO2Credential with no device = %v, want ErrNoDevice", err)
	}

	p, err := NewFIDO2(params, WithDevice("-r"))
	if err != nil {
		t.Fatal(err)
	}
	args := p.cmd.args
	if len(args) < 2 || args[len(args)-2] != "--" || args[len(args)-1] != "-r" {
		t.Fatalf("assert argv = %q, want it to end with -- and the device", args)
	}

	helper, argsFile, _ := echoingHelper(t, "fido2-cred", "1\n2\n3\n4\naWQ=\n")
	if _, err := NewFIDO2Credential(context.Background(), FIDO2CredentialParams{}, WithFIDO2Tools(helper, ""), WithDevice("-v")); err != nil {
		t.Fatal(err)
	}
	if got := readFixture(t, argsFile); !strings.HasSuffix(got, "--\n-v\nes256\n") {
		t.Fatalf("cred argv = %q, want -- before the device", got)
	}
}

// TestFIDO2TokenRoundTripsEveryRequirement is #246 D9: fido2Token wrote only
// the user-presence requirement, so a binding enrolled with a PIN or user
// verification was rebuilt from its token -- FromToken, what an unlock from
// the header uses -- into one that asked for neither.
func TestFIDO2TokenRoundTripsEveryRequirement(t *testing.T) {
	for _, params := range []FIDO2Params{
		{CredentialID: []byte("c"), Salt: []byte("s"), ClientPIN: true, UserVerification: true},
		{CredentialID: []byte("c"), Salt: []byte("s"), UserPresence: true},
	} {
		token := fido2Token(params)
		encoded, err := json.Marshal(token)
		if err != nil {
			t.Fatal(err)
		}
		var back luks2.Token
		if err := json.Unmarshal(encoded, &back); err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{
			`"fido2-clientPin-required":` + strconv.FormatBool(params.ClientPIN),
			`"fido2-uv-required":` + strconv.FormatBool(params.UserVerification),
		} {
			if !strings.Contains(string(encoded), field) {
				t.Errorf("token %s does not record %s", encoded, field)
			}
		}

		round, err := fido2ParamsFromToken(back)
		if err != nil {
			t.Fatal(err)
		}
		if round.ClientPIN != params.ClientPIN || round.UserVerification != params.UserVerification || round.UserPresence != params.UserPresence {
			t.Fatalf("round trip = %+v, want the requirements of %+v", round, params)
		}

		p, err := FromToken(back, WithDevice("/dev/hidraw9"))
		if err != nil {
			t.Fatal(err)
		}
		args := strings.Join(p.(*FIDO2).cmd.args, " ")
		if strings.Contains(args, "pin=true") != params.ClientPIN || strings.Contains(args, " -v") != params.UserVerification {
			t.Fatalf("argv from the token = %q, want the requirements of %+v", args, params)
		}
	}
}
