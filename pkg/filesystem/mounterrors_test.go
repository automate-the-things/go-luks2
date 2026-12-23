// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !integration

package filesystem

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/errs"
)

// requireMountError fails unless err is this package's *Error of the given
// kind that wraps cause.
func requireMountError(t *testing.T, err, kind, cause error) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("Mount = %v (%T), want an *Error", err, err)
	}
	if e.Kind != kind {
		t.Errorf("Mount error kind = %v, want %v (error: %v)", e.Kind, kind, err)
	}
	if !errors.Is(err, cause) {
		t.Errorf("Mount = %v, want its cause to be %v", err, cause)
	}
}

// TestMountOnAMissingTargetIsAnInvalidArgument checks the kind and cause of
// the early refusal, before any probe or syscall.
func TestMountOnAMissingTargetIsAnInvalidArgument(t *testing.T) {
	called := false
	withSys(t, func(s *sysT) {
		s.mount = func(string, string, string, uintptr, string) error {
			called = true
			return nil
		}
	})
	target := filepath.Join(t.TempDir(), "missing")
	err := Mount(t.Context(), MountParams{Source: "/dev/mapper/vol", Target: target, Type: Ext4})
	requireMountError(t, err, ErrInvalidArgument, os.ErrNotExist)
	if called {
		t.Error("Mount reached mount(2) with a missing mount point")
	}
}

// TestMountWrapsTheMountSyscallError checks that a failed mount(2) is ErrIO
// and keeps the errno as its cause.
func TestMountWrapsTheMountSyscallError(t *testing.T) {
	withSys(t, func(s *sysT) {
		s.mount = func(string, string, string, uintptr, string) error { return syscall.ENOENT }
	})
	err := Mount(t.Context(), MountParams{Source: "/dev/mapper/missing", Target: t.TempDir(), Type: Ext4})
	requireMountError(t, err, errs.ErrIO, syscall.ENOENT)
}
