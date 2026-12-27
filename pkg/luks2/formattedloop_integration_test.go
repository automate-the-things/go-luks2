// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package luks2

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	looppkg "github.com/jeremyhahn/go-luks2/pkg/loop"
)

const (
	// loopKillRoleEnv makes TestFormattedLoopIsReleasedWhenItsProcessIsKilled act
	// as the child that is killed.
	loopKillRoleEnv = "LUKS2_LOOP_KILL_CHILD"

	// loopKillReady starts the line on which the child names its device and
	// image.
	loopKillReady = "loop-kill-ready "
)

// TestFormattedLoopIsReleasedWhenItsProcessIsKilled kills a process that holds a
// formattedLoop device, so that no cleanup runs, and requires the kernel to
// release the device.
func TestFormattedLoopIsReleasedWhenItsProcessIsKilled(t *testing.T) {
	if os.Getenv(loopKillRoleEnv) != "" {
		loop, image := formattedLoop(t)
		fmt.Printf("\n%s%q %q\n", loopKillReady, loop, image)
		// Until the parent kills this process, or ends itself.
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	requireRoot(t)

	// The image outlives the child, which cannot remove it.
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFormattedLoopIsReleasedWhenItsProcessIsKilled$") // #nosec G204 -- this test binary, re-executed
	// T.TempDir uses GOTMPDIR where it is set, and TMPDIR otherwise.
	cmd.Env = append(os.Environ(), loopKillRoleEnv+"=1", "TMPDIR="+dir, "GOTMPDIR="+dir)
	cmd.WaitDelay = 10 * time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close() }()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting the child: %v", err)
	}
	waited := false
	defer func() {
		if !waited {
			cancel()
			_ = cmd.Wait()
		}
	}()

	// The context kills a child that never gets ready, which ends this read.
	var loop, image string
	var output strings.Builder
	for lines := bufio.NewScanner(stdout); image == "" && lines.Scan(); {
		output.WriteString(lines.Text() + "\n")
		if names, ok := strings.CutPrefix(lines.Text(), loopKillReady); ok {
			if _, err := fmt.Sscanf(names, "%q %q", &loop, &image); err != nil {
				t.Fatalf("the child printed %q: %v", lines.Text(), err)
			}
		}
	}
	if image == "" {
		cancel()
		waited = true
		err := cmd.Wait()
		t.Fatalf("the child ended before its device was ready: %v\n%s%s", err, output.String(), stderr.String())
	}

	device, err := looppkg.Find(ctx, image)
	if err != nil {
		t.Fatalf("the child's device before the kill: %v", err)
	}
	if device.Path() != loop {
		t.Fatalf("%s is attached to %s, the child reported %s", image, device.Path(), loop)
	}

	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("killing the child: %v", err)
	}
	waited = true
	err = cmd.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Errorf("the child ended with %v, want SIGKILL", err)
	} else if status, ok := exit.Sys().(syscall.WaitStatus); !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Errorf("the child ended with %v, want SIGKILL", err)
	}
	requireLoopReleased(t, image)
}
