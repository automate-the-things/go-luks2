// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package errs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"testing"
	"time"
)

var errKind = errors.New("kind")

func TestErrorRendersOnlyThePartsThatArePresent(t *testing.T) {
	cause := errors.New("cause")
	for _, tc := range []struct {
		err  *Error
		want string
	}{
		{&Error{Kind: errKind, Detail: "detail", Err: cause}, "kind: detail: cause"},
		{&Error{Kind: errKind, Detail: "detail"}, "kind: detail"},
		{&Error{Kind: errKind, Err: cause}, "kind: cause"},
		{&Error{Kind: errKind}, "kind"},
		{&Error{Detail: "detail", Err: cause}, "detail: cause"},
		{&Error{Detail: "detail"}, "detail"},
		{&Error{Err: cause}, "cause"},
		{&Error{}, ""},
	} {
		if got := tc.err.Error(); got != tc.want {
			t.Errorf("%#v.Error() = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestErrorRendersTheBoundaryWhenAtHasRun(t *testing.T) {
	cause := errors.New("cause")
	for _, tc := range []struct {
		err  *Error
		want string
	}{
		{&Error{Op: "Volume.Open", Path: "/dev/loop0", Kind: errKind, Detail: "detail", Err: cause}, "Volume.Open /dev/loop0: kind: detail: cause"},
		{&Error{Op: "Volume.Open", Kind: errKind}, "Volume.Open: kind"},
		{&Error{Path: "/dev/loop0", Kind: errKind}, "/dev/loop0: kind"},
	} {
		if got := tc.err.Error(); got != tc.want {
			t.Errorf("%#v.Error() = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestErrorRendersThePkgPrefixOncePkgIsSet(t *testing.T) {
	err := At("luks2", "Volume.Open", "/dev/loop0", &Error{Kind: errKind, Detail: "detail"})
	want := "luks2: Volume.Open /dev/loop0: kind: detail"
	if got := err.Error(); got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

// hidingError unwraps to an error its own text leaves out.
type hidingError struct{ err error }

func (hidingError) Error() string   { return "hidden" }
func (e hidingError) Unwrap() error { return e.err }

// uncomparableError is a kind that == panics on.
type uncomparableError []string

func (uncomparableError) Error() string { return "uncomparable" }

// TestErrorNamesAKindTheCausePrintsOnce: the outer kind is left out exactly
// when the cause's own text has the same kind, whatever carries it there.
func TestErrorNamesAKindTheCausePrintsOnce(t *testing.T) {
	kind := errors.New("luks2: not supported")
	other := errors.New("luks2: invalid header")
	inner := func() *Error { return &Error{Kind: kind, Detail: "inner"} }
	for _, tc := range []struct {
		name string
		err  *Error
		// bare is the text before At has run, stamped the text after it.
		bare, stamped string
	}{
		{"classified cause", &Error{Kind: kind, Detail: "outer", Err: inner()},
			"luks2: outer: not supported: inner", "luks2: Op /dev/x: outer: not supported: inner"},
		{"two wrappers", &Error{Kind: kind, Detail: "outer", Err: &Error{Kind: kind, Detail: "middle", Err: inner()}},
			"luks2: outer: middle: not supported: inner", "luks2: Op /dev/x: outer: middle: not supported: inner"},
		{"no detail", &Error{Kind: kind, Err: inner()},
			"luks2: not supported: inner", "luks2: Op /dev/x: not supported: inner"},
		{"the sentinel itself", &Error{Kind: kind, Detail: "outer", Err: kind},
			"luks2: outer: not supported", "luks2: Op /dev/x: outer: not supported"},
		{"under an unclassified wrapper", &Error{Kind: kind, Detail: "outer", Err: &Error{Detail: "middle", Err: inner()}},
			"luks2: outer: middle: luks2: not supported: inner", "luks2: Op /dev/x: outer: middle: luks2: not supported: inner"},
		{"through fmt.Errorf", &Error{Kind: context.Canceled, Detail: "outer", Err: fmt.Errorf("middle: %w", context.Canceled)},
			"outer: middle: context canceled", "luks2: Op /dev/x: outer: middle: context canceled"},
		{"joined", &Error{Kind: kind, Detail: "outer", Err: errors.Join(io.EOF, inner())},
			"luks2: outer: EOF\nluks2: not supported: inner", "luks2: Op /dev/x: outer: EOF\nluks2: not supported: inner"},
		{"another kind", &Error{Kind: other, Detail: "outer", Err: inner()},
			"luks2: invalid header: outer: not supported: inner", "luks2: Op /dev/x: invalid header: outer: not supported: inner"},
		{"the same words in free text", &Error{Kind: kind, Detail: "outer", Err: errors.New("luks2: not supported")},
			"luks2: not supported: outer: not supported", "luks2: Op /dev/x: not supported: outer: not supported"},
		{"a cause that hides it", &Error{Kind: kind, Detail: "outer", Err: hidingError{inner()}},
			"luks2: not supported: outer: hidden", "luks2: Op /dev/x: not supported: outer: hidden"},
		{"an uncomparable kind", &Error{Kind: uncomparableError{}, Detail: "outer", Err: uncomparableError{}},
			"uncomparable: outer: uncomparable", "luks2: Op /dev/x: uncomparable: outer: uncomparable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.Error(); got != tc.bare {
				t.Errorf("Error() = %q, want %q", got, tc.bare)
			}
			if got := tc.err.Unwrap(); len(got) != 2 {
				t.Errorf("Unwrap() = %v, want the kind and the cause", got)
			}
			if got := At("luks2", "Op", "/dev/x", tc.err).Error(); got != tc.stamped {
				t.Errorf("after At, Error() = %q, want %q", got, tc.stamped)
			}
		})
	}
}

func TestAtFillsOpAndPathOnlyWhenEmpty(t *testing.T) {
	e := &Error{Kind: errKind}
	got := At("luks2", "Volume.Open", "/dev/loop0", e)
	if got != e {
		t.Fatal("At must return the same *Error, not wrap it again")
	}
	if e.Op != "Volume.Open" || e.Path != "/dev/loop0" {
		t.Fatalf("At did not fill empty Op/Path: %+v", e)
	}

	// A second At, from an outer boundary, must not overwrite what the
	// first one already set -- "never stacks a second wrapper".
	At("luks2", "Volume.Format", "/dev/other", e)
	if e.Op != "Volume.Open" || e.Path != "/dev/loop0" {
		t.Fatalf("a second At overwrote the first boundary's Op/Path: %+v", e)
	}
}

func TestAtPassesThroughANonErrsError(t *testing.T) {
	plain := errors.New("not an *errs.Error")
	if got := At("luks2", "Volume.Open", "/dev/loop0", plain); got != plain {
		t.Errorf("At(%v) = %v, want the same error unchanged", plain, got)
	}
}

func TestAtOnNilReturnsNil(t *testing.T) {
	if got := At("luks2", "Volume.Open", "/dev/loop0", nil); got != nil {
		t.Errorf("At(nil) = %v, want nil", got)
	}
}

func TestUnwrapReachesTheKindAndTheCause(t *testing.T) {
	cause := &fs.PathError{Op: "open", Path: "/dev/x", Err: fs.ErrPermission}
	var err error = &Error{Kind: errKind, Detail: "open the device", Err: cause}

	if !errors.Is(err, errKind) {
		t.Error("the kind is not reachable")
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Error("the cause's own sentinel is not reachable")
	}
	var pathErr *fs.PathError
	if !errors.As(err, &pathErr) || pathErr != cause {
		t.Error("the typed cause is not reachable")
	}
	if got := (&Error{}).Unwrap(); len(got) != 0 {
		t.Errorf("an empty error unwraps to %v", got)
	}
}

func TestKindOfTakesTheInnerClassificationOverTheFallback(t *testing.T) {
	inner := &Error{Kind: errKind, Detail: "inner"}
	if got := KindOf(inner, io.ErrClosedPipe); got != errKind {
		t.Errorf("KindOf(classified, fallback) = %v, want the inner Kind %v", got, errKind)
	}
}

func TestKindOfFallsBackWhenErrIsNotClassified(t *testing.T) {
	plain := errors.New("not an *errs.Error")
	if got := KindOf(plain, io.ErrClosedPipe); got != io.ErrClosedPipe {
		t.Errorf("KindOf(unclassified, fallback) = %v, want fallback %v", got, io.ErrClosedPipe)
	}
}

func TestKindOfPrefersCtxErrOverAnythingElse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wrapped := fmt.Errorf("wrapped: %w", ctx.Err())
	if got := KindOf(wrapped, io.ErrClosedPipe); got != context.Canceled {
		t.Errorf("KindOf(canceled ctx, fallback) = %v, want context.Canceled", got)
	}

	deadlineCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	<-deadlineCtx.Done()
	if got := KindOf(deadlineCtx.Err(), io.ErrClosedPipe); got != context.DeadlineExceeded {
		t.Errorf("KindOf(expired deadline, fallback) = %v, want context.DeadlineExceeded", got)
	}
}
