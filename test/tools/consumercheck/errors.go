package main

import (
	"errors"
	"fmt"
	"strings"
)

// ErrUsage is a command line the check cannot run with.
var ErrUsage = errors.New("usage")

// ErrNoTag is a repository with no v* tag to default to.
var ErrNoTag = errors.New("no v* tag in the repository")

// ErrBadModule is an export whose go.mod names no module or no go version.
var ErrBadModule = errors.New("export go.mod")

// ErrInsideRepo is a temporary directory inside the repository checked.
var ErrInsideRepo = errors.New("temporary directory inside the repository")

// ErrUnsafePath is an archive entry that would land outside the export.
var ErrUnsafePath = errors.New("archive entry outside the export")

// ErrCheckFailed is a consumer check that ran and found failures.
var ErrCheckFailed = errors.New("consumer check failed")

// ErrBadAssets is a release asset directory that fails its checksums or
// whose binary does not report the tag.
var ErrBadAssets = errors.New("release assets")

// ErrUnknownProgram is returned for a command naming a program consumercheck
// does not run.
var ErrUnknownProgram = errors.New("unknown program")

// StepError is one failed step of the check, with the tail of its output.
type StepError struct {
	Step   string
	Output string
	Err    error
}

func (e *StepError) Error() string {
	msg := fmt.Sprintf("%s: %v", e.Step, e.Err)
	if out := strings.TrimSpace(e.Output); out != "" {
		msg += "\n" + indent(out)
	}
	return msg
}

func (e *StepError) Unwrap() error { return e.Err }

// indent prefixes every line of s with four spaces and adds no final newline:
// a step's output ends its error message. The indent of test/tools/require-tool
// differs on purpose; it ends its quote with a newline.
func indent(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = "    " + l
	}
	return strings.Join(lines, "\n")
}
