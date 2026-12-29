// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

// Package errs is the one error shape of this module.
//
// Packages in the module report a failure they classify as an *Error: the
// sentinel that classifies it (Kind), the object and the reason in words
// (Detail), and the typed cause (Err). Some errors are not an *Error: a plain
// context error, and the few error types an internal package declares for
// itself. errors.Is and errors.As reach both Kind and Err, so a
// caller can branch on the classification and still reach the cause, such as
// a *fs.PathError or a unix.Errno.
package errs

import (
	"context"
	"errors"
	"reflect"
	"strings"
)

// Error is a classified failure.
type Error struct {
	// Op is the exported entry point that failed, "Type.Method" or "Func"
	// ("Volume.AddKeyslot"). Set once, by At, at the boundary; empty until
	// then.
	Op string

	// Path is the device or file the operation was opened on, if any. Set
	// together with Op, by At.
	Path string

	// Kind is the sentinel that classifies the failure.
	Kind error

	// Detail says which object failed and why, in words.
	Detail string

	// Err is the underlying cause, or nil.
	Err error

	// pkg is the reporting package's prefix ("luks2", "dmcrypt", ...), set
	// by At. It is never set directly by a literal: a package has exactly
	// one prefix, named at its own boundary.
	pkg string
}

// At fills each of the package prefix, Op and Path that is still unset on err,
// in place, if err itself is an *Error, and returns err unchanged otherwise:
// an *Error wrapped inside another error is not looked for. Every exported
// entry point calls it exactly once, on the way out, with its own pkg prefix:
// this never stacks a second wrapper, and what a lower boundary that called At
// first has already set is kept.
func At(pkg, op, path string, err error) error {
	if err == nil {
		return nil
	}
	e, ok := err.(*Error)
	if !ok {
		return err
	}
	if e.pkg == "" {
		e.pkg = pkg
	}
	if e.Op == "" {
		e.Op = op
	}
	if e.Path == "" {
		e.Path = path
	}
	return e
}

// KindOf reports the classification a new wrapper around err should carry:
// context.Canceled or context.DeadlineExceeded if err matches one of them, the
// already-set Kind of the first *Error in err's chain (a wrapper around an
// already-classified error takes that error's kind), or fallback if err is not
// classified at all.
func KindOf(err error, fallback error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var e *Error
	if errors.As(err, &e) && e.Kind != nil {
		return e.Kind
	}
	return fallback
}

// Error renders "<pkg>: <op> <path>: <kind>: <detail>: <cause>", leaving out
// every part that is empty, and the kind when the cause's text already has the
// same kind: a text names a kind once. pkg, Op and Path are empty until At has run, so
// an *Error built and never passed through At -- an internal error before it
// reaches an exported entry point -- renders as "<kind>: <detail>: <cause>".
func (e *Error) Error() string {
	head := e.pkg
	if opPath := strings.TrimSpace(e.Op + " " + e.Path); opPath != "" {
		if head != "" {
			head += ": "
		}
		head += opPath
	}

	var tail strings.Builder
	named := head != "" // whether the text names the package already
	prefix := ""        // the prefix of a kind that is left to the cause
	part := func(s string) {
		if s == "" {
			return
		}
		if tail.Len() > 0 {
			tail.WriteString(": ")
		}
		tail.WriteString(s)
	}
	if e.Kind != nil {
		// The head already names the package, and a message names it
		// exactly once, so the sentinel's own prefix -- its package's, or the module-wide
		// "luks2: " of a sentinel re-exported by value -- is dropped here.
		kind := e.Kind.Error()
		if head != "" {
			kind = strings.TrimPrefix(kind, e.pkg+": ")
			kind = strings.TrimPrefix(kind, "luks2: ")
		}
		named = named || strings.HasPrefix(kind, "luks2: ")
		// A wrapper usually carries the kind of its cause. The cause then
		// says it, next to the reason, and only the prefix stays in front.
		switch {
		case !printsKind(e.Err, e.Kind):
			part(kind)
		case head == "" && named:
			prefix = "luks2: "
		}
	}
	part(e.Detail)
	if e.Err != nil {
		// A cause is usually classified too. Its prefix is dropped once this
		// message has named the package, in the head or for the kind.
		cause := e.Err.Error()
		if head != "" {
			cause = strings.TrimPrefix(cause, e.pkg+": ")
		}
		if named {
			cause = strings.TrimPrefix(cause, "luks2: ")
		}
		part(cause)
	}

	switch {
	case head == "":
		return prefix + tail.String()
	case tail.Len() == 0:
		return head
	default:
		return head + ": " + tail.String()
	}
}

// printsKind reports whether the text of err has the kind itself in it: err is
// kind, is an *Error of that kind, or wraps one that is and prints it. Equal
// words from another error do not count, and neither does a kind that err
// unwraps to but leaves out of its text.
func printsKind(err, kind error) bool {
	if err == nil || !reflect.ValueOf(kind).Comparable() {
		return false
	}
	if err == kind {
		return true
	}
	switch e := err.(type) {
	case *Error:
		return e.Kind == kind || printsKind(e.Err, kind)
	case interface{ Unwrap() error }:
		inner := e.Unwrap()
		return printsKind(inner, kind) && strings.Contains(err.Error(), inner.Error())
	case interface{ Unwrap() []error }:
		for _, inner := range e.Unwrap() {
			if printsKind(inner, kind) && strings.Contains(err.Error(), inner.Error()) {
				return true
			}
		}
	}
	return false
}

// Unwrap returns the classifying sentinel and the cause, so errors.Is and
// errors.As reach both.
func (e *Error) Unwrap() []error {
	out := make([]error, 0, 2)
	if e.Kind != nil {
		out = append(out, e.Kind)
	}
	if e.Err != nil {
		out = append(out, e.Err)
	}
	return out
}
