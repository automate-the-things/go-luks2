// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64) && !integration

package secret

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"unsafe"

	"github.com/jeremyhahn/go-enclave"
	"golang.org/x/sys/unix"
)

const (
	// refusedReleaseMarker selects the child half of
	// TestReleaseRefusedMunmapIsLockedMemoryError.
	refusedReleaseMarker = "GO_LUKS2_REFUSED_RELEASE_CHILD"

	// refusedReleaseChecked is printed once the child has checked the report.
	refusedReleaseChecked = "refused release reported as pages still held"
)

// TestReleaseRefusedMunmapIsLockedMemoryError: when the release of a frozen
// enclave meets a denied mprotect and then a refused munmap, Destroy's report
// must carry the munmap refusal as a *enclave.LockedMemoryError. Release's
// contract reads ErrLockedMemoryUnavailable as "the pages are still mapped";
// go-enclave v0.12.0-alpha returned that munmap errno bare, so it read as
// neither. The faults are injected by a seccomp filter in a child process,
// matched to this enclave's mapping alone.
func TestReleaseRefusedMunmapIsLockedMemoryError(t *testing.T) {
	if os.Getenv(refusedReleaseMarker) == "1" {
		refusedReleaseChild(t)
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestReleaseRefusedMunmapIsLockedMemoryError$", "-test.v")
	cmd.Env = append(os.Environ(), refusedReleaseMarker+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the child failed (%v):\n%s", err, out)
	}
	if !strings.Contains(string(out), refusedReleaseChecked) {
		t.Fatalf("the child never reported checking the release report:\n%s", out)
	}
}

func refusedReleaseChild(t *testing.T) {
	t.Helper()

	e, err := system.Clone("test", []byte("MATERIAL-held-in-a-frozen-enclave"))
	if err != nil {
		t.Fatalf("Clone: %v", err)
	}

	// The mapping is | preguard page | canary … data | postguard page |, and
	// release's mprotect and munmap both start at the preguard.
	var data uintptr
	if err := Borrow("test", e, func(b []byte) error {
		data = uintptr(unsafe.Pointer(unsafe.SliceData(b)))
		return nil
	}); err != nil {
		t.Fatalf("Borrow: %v", err)
	}
	page := uintptr(os.Getpagesize())
	base := data&^(page-1) - page

	if err := refuseAt(base); err != nil {
		t.Fatalf("installing the seccomp filter: %v", err)
	}

	report := system.Destroy(e)
	if report == nil {
		t.Fatal("Destroy returned nil although mprotect and munmap were refused")
	}
	if !errors.Is(report, enclave.ErrLockedMemoryUnavailable) {
		t.Fatalf("report %v does not match ErrLockedMemoryUnavailable", report)
	}
	if errors.Is(report, enclave.ErrReleasedWithoutWipe) {
		t.Fatalf("report %v claims an unwiped release, but the pages were never unmapped", report)
	}

	var found bool
	for _, lme := range lockedMemoryErrors(report) {
		if errors.Is(lme.Cause, unix.ENOMEM) {
			found = true
		}
	}
	if !found {
		t.Fatalf("the refused munmap (ENOMEM) is not a *enclave.LockedMemoryError in report %v", report)
	}
	fmt.Println(refusedReleaseChecked)
	// The pages stay mapped and mlock'd; the process exits and takes them.
}

// lockedMemoryErrors collects every *enclave.LockedMemoryError in err's tree,
// not descending into one (its Unwrap is its system call's errno).
func lockedMemoryErrors(err error) []*enclave.LockedMemoryError {
	if err == nil {
		return nil
	}
	if lme, ok := err.(*enclave.LockedMemoryError); ok {
		return []*enclave.LockedMemoryError{lme}
	}
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		var all []*enclave.LockedMemoryError
		for _, e := range u.Unwrap() {
			all = append(all, lockedMemoryErrors(e)...)
		}
		return all
	case interface{ Unwrap() error }:
		return lockedMemoryErrors(u.Unwrap())
	}
	return nil
}

// refuseAt installs, on every thread, a seccomp filter that fails
// mprotect(addr, …) with EPERM and munmap(addr, …) with ENOMEM, and allows
// every other system call.
func refuseAt(addr uintptr) error {
	lo, hi := uint32(uint64(addr)), uint32(uint64(addr)>>32)
	const (
		nrOff  = 0
		arg0Lo = 16 // seccomp_data.args[0], little-endian
		arg0Hi = 20
	)
	ld := func(off uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: off}
	}
	jeq := func(k uint32, jf uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: k, Jf: jf}
	}
	ret := func(k uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: k}
	}
	filter := []unix.SockFilter{
		/* 0 */ ld(nrOff),
		/* 1 */ jeq(unix.SYS_MPROTECT, 5), // else 7
		/* 2 */ ld(arg0Lo),
		/* 3 */ jeq(lo, 9), // else 13
		/* 4 */ ld(arg0Hi),
		/* 5 */ jeq(hi, 7), // else 13
		/* 6 */ ret(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)),
		/* 7 */ jeq(unix.SYS_MUNMAP, 5), // else 13
		/* 8 */ ld(arg0Lo),
		/* 9 */ jeq(lo, 3), // else 13
		/* 10 */ ld(arg0Hi),
		/* 11 */ jeq(hi, 1), // else 13
		/* 12 */ ret(unix.SECCOMP_RET_ERRNO | uint32(unix.ENOMEM)),
		/* 13 */ ret(unix.SECCOMP_RET_ALLOW),
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("PR_SET_NO_NEW_PRIVS: %w", err)
	}
	r, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	if r != 0 {
		// TSYNC names the thread it could not synchronize.
		return fmt.Errorf("seccomp: thread %d not synchronized", r)
	}
	return nil
}
