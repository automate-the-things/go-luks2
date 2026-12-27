// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package harness

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-luks2/pkg/dmcrypt"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

func TestUnlockVolumeRefusesAnUnregisteredSuite(t *testing.T) {
	var none *Suite
	if err := none.UnlockVolume("unused.img", []byte("unused"), "unused"); err == nil {
		t.Error("a nil suite unlocked a volume nothing would record")
	}
}

func TestActivateWithPassphraseCallsActivateOnlyWithAKey(t *testing.T) {
	path := CreateImage(t, "activate.img", 32, nil)
	if err := FormatFast(path, "right-pass"); err != nil {
		t.Fatalf("FormatFast: %v", err)
	}
	refused := errors.New("refused")
	calls := 0
	activate := func(_ context.Context, v *luks2.Volume, _ *luks2.Key, name string) (*dmcrypt.Mapping, error) {
		calls++
		if v.Path() != path || name != "mapped" {
			t.Errorf("activate got %s as %s, want %s as mapped", v.Path(), name, path)
		}
		return nil, refused
	}
	if _, err := ActivateWithPassphrase(context.Background(), path, []byte("wrong-pass"), "mapped", activate); err == nil || calls != 0 {
		t.Errorf("a wrong passphrase: error %v after %d activations", err, calls)
	}
	if _, err := ActivateWithPassphrase(context.Background(), path, []byte("right-pass"), "mapped", activate); !errors.Is(err, refused) || calls != 1 {
		t.Errorf("error %v after %d activations, want activate's own error after one", err, calls)
	}
}
