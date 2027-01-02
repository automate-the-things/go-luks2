// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

// Command surfacecompat holds the recorded public surfaces of this module to
// what its last release had.
//
//	go run ./test/tools/surfacecompat [ROOT]
//	go run ./test/tools/surfacecompat release VERSION [ROOT]
//
// ROOT is the module's root directory, the current directory when left out.
// The other guards of make api-diff hold the code to the listings and goldens
// in the tree. This one holds those files to
// docs/public-surface-stability/released.json, so recording a listing or a
// golden again does not accept a break. It needs no tag and no network.
//
// It compares only when docs/public-surface-stability/approved-breaks.json
// has "frozen" set to true, and accepts a break only when an entry of "breaks"
// in that file names it. An entry that names no break fails, and so does a
// release record that is not of the newest section of CHANGELOG.md. What counts
// as a break is in docs/public-surface-stability/architecture.md. Every other
// break is reported, one a line as "<surface file>: <change>", and the command
// exits 1. A malformed command line exits 2.
//
// With release it prepares the release of VERSION, as make changelog-assemble
// does: after the same check it writes released.json from the tree, moves the
// entries from "breaks" to "released" and prints the release notes of each, or
// nothing when there is no entry. When it fails the check it writes nothing.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "release" {
		return runRelease(args[1:], stdout, stderr)
	}
	root := "."
	switch len(args) {
	case 0:
	case 1:
		root = args[0]
	default:
		return report(stderr, ErrUsage)
	}
	release, approved, err := CheckTree(os.DirFS(root))
	switch {
	case err != nil:
		return report(stderr, err)
	case release == "":
		fmt.Fprintln(stdout, "surfacecompat: not frozen, nothing compared with a release")
	case len(approved) > 0:
		fmt.Fprintf(stdout, "surfacecompat: every public surface holds what %s had, except:\n", release)
		for _, a := range approved {
			fmt.Fprintf(stdout, "  approved (%s): %s\n", a.Approval, a.change())
		}
	default:
		fmt.Fprintf(stdout, "surfacecompat: every public surface holds what %s had\n", release)
	}
	return 0
}

// runRelease is run for the operands after "release".
func runRelease(args []string, stdout, stderr io.Writer) int {
	dir := "."
	switch len(args) {
	case 1:
	case 2:
		dir = args[1]
	default:
		return report(stderr, ErrUsage)
	}
	notes, err := Release(dir, args[0])
	if err != nil {
		return report(stderr, err)
	}
	fmt.Fprint(stdout, notes)
	return 0
}

// report prints err and returns the exit status for it.
func report(stderr io.Writer, err error) int {
	switch {
	case errors.Is(err, ErrUsage):
		fmt.Fprintf(stderr, "surfacecompat: %v: surfacecompat [ROOT] | surfacecompat release VERSION [ROOT]\n", err)
		return 2
	case errors.Is(err, ErrBroken):
		fmt.Fprintf(stderr, "surfacecompat: %v\nrecording a listing or a golden again accepts no break; see docs/public-surface-stability/architecture.md\n", err)
	default:
		fmt.Fprintf(stderr, "surfacecompat: %v\n", err)
	}
	return 1
}
