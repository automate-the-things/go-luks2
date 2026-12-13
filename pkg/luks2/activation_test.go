// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2

import (
	"context"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/internal/reencryptlive"
)

// TestActivationHoldKeepsTheSharedLockThroughInstall checks that the hold
// pkg/dmcrypt's Activate installs its table through keeps the volume's
// device lock from reading the target until the table is installed: a
// writer, an online rotation among them, cannot take the lock in between.
func TestActivationHoldKeepsTheSharedLockThroughInstall(t *testing.T) {
	path := formattedVolumeImage(t, "hold.img", "", "")
	v, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = v.Close() }()
	v.sys.blockDeviceOf = func(*os.File) (uint64, error) { return 0x0703, nil }
	pass := newTestPassphrase(t)
	defer func() { _ = pass.Destroy() }()
	key, err := v.Unlock(context.Background(), pass)
	if err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	defer key.Destroy()
	want, err := v.Target(context.Background(), key)
	if err != nil {
		t.Fatalf("Target failed: %v", err)
	}
	h, err := v.Header(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	hold, ok := reencryptlive.ActivationAs[func(context.Context, *Volume, *Key, func(string, *Target) error) error]()
	if !ok {
		t.Fatal("pkg/luks2 registered no activation hold of the type pkg/dmcrypt reads")
	}
	installed := errors.New("installed")
	err = hold(context.Background(), v, key, func(uuid string, got *Target) error {
		if probe := foreignExclusiveProbe(path); !errors.Is(probe, unix.EWOULDBLOCK) {
			t.Errorf("a writer's LOCK_EX during install = %v, want EWOULDBLOCK", probe)
		}
		if uuid != h.UUID() || got.Offset != want.Offset || got.Length != want.Length || got.Cipher != want.Cipher {
			t.Errorf("install got uuid %q target %+v, want %q %+v", uuid, got, h.UUID(), want)
		}
		return installed
	})
	if !errors.Is(err, installed) {
		t.Fatalf("hold = %v, want install's error", err)
	}
	if probe := foreignExclusiveProbe(path); probe != nil {
		t.Fatalf("a writer's LOCK_EX after the hold = %v, want nil", probe)
	}
}

// TestActivationHoldRefusesAWrongKey checks that the hold verifies the key
// as Target does and never calls install with an unverified key.
func TestActivationHoldRefusesAWrongKey(t *testing.T) {
	path := formattedVolumeImage(t, "hold-wrong.img", "", "")
	v, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = v.Close() }()
	other := formattedVolumeImage(t, "hold-other.img", "", "")
	ov, err := Open(context.Background(), other, withTestSys(testVolumeSys()))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = ov.Close() }()
	pass := newTestPassphrase(t)
	defer func() { _ = pass.Destroy() }()
	key, err := ov.Unlock(context.Background(), pass)
	if err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	defer key.Destroy()
	called := false
	err = holdForActivation(context.Background(), v, key, func(string, *Target) error { called = true; return nil })
	if !errors.Is(err, ErrWrongKey) || called {
		t.Fatalf("hold with another volume's key = %v (install called %v), want ErrWrongKey", err, called)
	}
}
