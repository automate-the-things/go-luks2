// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package device

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/errs"
)

// TestClassifyOpenTypesAPermissionFailure is the contract itself: both
// errnos the kernel uses for "you may not", classified, with the cause still
// reachable.
func TestClassifyOpenTypesAPermissionFailure(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EACCES, syscall.EPERM} {
		t.Run(errno.Error(), func(t *testing.T) {
			cause := &fs.PathError{Op: "open", Path: "/dev/sdb1", Err: errno}

			err := ClassifyOpen("read the LUKS2 header", cause)
			if !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("ClassifyOpen = %v, want an error wrapping ErrPermissionDenied", err)
			}
			// A caller that already branched on the standard library's sentinel
			// must not have to change.
			if !errors.Is(err, os.ErrPermission) {
				t.Fatalf("the classified error no longer matches os.ErrPermission: %v", err)
			}
			if !errors.Is(err, errno) {
				t.Fatalf("the classified error no longer reaches the errno: %v", err)
			}
			// Naming the operation is the difference between a verdict and a
			// remedy: the message has to say what was being attempted.
			if !strings.Contains(err.Error(), "read the LUKS2 header") {
				t.Fatalf("the classified error does not name the operation: %v", err)
			}
			if !strings.Contains(err.Error(), "RAW BLOCK DEVICE") {
				t.Fatalf("the classified error carries no remedy: %v", err)
			}
		})
	}
}

// TestClassifyOpenLeavesEverythingElseAlone is the other half. Wrapping
// every open failure would rewrite the message of every failure in the package
// to buy a distinction only one of them needs.
func TestClassifyOpenLeavesEverythingElseAlone(t *testing.T) {
	for errno, kind := range map[syscall.Errno]error{syscall.ENOENT: ErrNotFound, syscall.ENOTDIR: errs.ErrIO, syscall.EIO: errs.ErrIO} {
		t.Run(errno.Error(), func(t *testing.T) {
			cause := &fs.PathError{Op: "open", Path: "/dev/sdb1", Err: errno}

			err := ClassifyOpen("read the LUKS2 header", cause)
			var e *errs.Error
			if !errors.As(err, &e) || !errors.Is(err, kind) {
				t.Fatalf("ClassifyOpen of a %v failure = %v, want an *errs.Error of kind %v", errno, err, kind)
			}
			if !errors.Is(err, cause) {
				t.Fatalf("the cause of a %v failure is not reachable: %v", errno, err)
			}
			if errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("a %v failure was classified as a permission failure: %v", errno, err)
			}
		})
	}

	if err := ClassifyOpen("read the LUKS2 header", nil); err != nil {
		t.Fatalf("ClassifyOpen(nil) = %v, want nil", err)
	}
}

// TestClassifyOpenNamesTheOperationOfAnInUseFailure: the in-use error says what was being attempted.
func TestClassifyOpenNamesTheOperationOfAnInUseFailure(t *testing.T) {
	cause := &fs.PathError{Op: "open", Path: "/dev/sdb1", Err: syscall.EBUSY}
	err := ClassifyOpen("format the device", cause)
	if !errors.Is(err, ErrInUse) || !errors.Is(err, syscall.EBUSY) || !strings.Contains(err.Error(), "format the device") {
		t.Fatalf("ClassifyOpen(EBUSY) = %v, want ErrInUse naming the operation and keeping the errno", err)
	}
}
