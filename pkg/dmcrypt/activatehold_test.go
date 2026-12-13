// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package dmcrypt

import (
	"context"
	"errors"
	"testing"

	"github.com/anatol/devmapper.go"

	"github.com/jeremyhahn/go-luks2/internal/reencryptlive"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

type activationHold = func(context.Context, *luks2.Volume, *luks2.Key, func(string, *luks2.Target) error) error

// swapActivationHold makes hold pkg/luks2's activation hold for the test.
func swapActivationHold(t *testing.T, hold activationHold) {
	t.Helper()
	prev := reencryptlive.SetActivation(hold)
	t.Cleanup(func() { reencryptlive.SetActivation(prev) })
}

// TestActivateInstallsItsTableInsideTheHold checks that Activate creates,
// loads and resumes its mapping while pkg/luks2's hold keeps the volume's
// device lock, so an online rotation's holder check cannot miss it.
func TestActivateInstallsItsTableInsideTheHold(t *testing.T) {
	fake := newFakeDeviceMapper()
	fake.install(t)
	ring := &fakeKeyring{}
	ring.install(t)
	held := false
	fake.onLoad = func(string, string, []devmapper.Table) {
		if !held {
			t.Error("Activate loaded its table outside the volume's device lock")
		}
	}
	swapActivationHold(t, func(_ context.Context, _ *luks2.Volume, _ *luks2.Key, install func(string, *luks2.Target) error) error {
		held = true
		defer func() { held = false }()
		return install("abc", testTarget())
	})
	m, err := Activate(context.Background(), &luks2.Volume{}, testKey(t, make([]byte, 32)), "held")
	if err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if m == nil || len(fake.loaded) != 1 {
		t.Fatalf("Activate loaded %d tables, want 1", len(fake.loaded))
	}
}

// TestActivateReportsTheHoldsRefusal checks that a hold that refuses before
// install -- a wrong key, a closed volume, a lock it cannot take -- maps
// nothing and returns the refusal.
func TestActivateReportsTheHoldsRefusal(t *testing.T) {
	fake := newFakeDeviceMapper()
	fake.install(t)
	refused := errors.New("the key does not open the volume")
	swapActivationHold(t, func(context.Context, *luks2.Volume, *luks2.Key, func(string, *luks2.Target) error) error {
		return refused
	})
	if _, err := Activate(context.Background(), &luks2.Volume{}, testKey(t, make([]byte, 32)), "refused"); !errors.Is(err, refused) {
		t.Fatalf("Activate = %v, want the hold's refusal", err)
	}
	if len(fake.loaded) != 0 {
		t.Fatalf("a refused activation loaded %d tables", len(fake.loaded))
	}
}

// TestActivateWithoutAHoldIsRefused checks that Activate maps nothing when
// pkg/luks2 registered no hold of the type it reads.
func TestActivateWithoutAHoldIsRefused(t *testing.T) {
	fake := newFakeDeviceMapper()
	fake.install(t)
	prev := reencryptlive.SetActivation(nil)
	t.Cleanup(func() { reencryptlive.SetActivation(prev) })
	if _, err := Activate(context.Background(), &luks2.Volume{}, testKey(t, make([]byte, 32)), "nohold"); !errors.Is(err, reencryptlive.ErrNoDriver) {
		t.Fatalf("Activate without a hold = %v, want ErrNoDriver", err)
	}
	if len(fake.loaded) != 0 {
		t.Fatalf("Activate without a hold loaded %d tables", len(fake.loaded))
	}
}
