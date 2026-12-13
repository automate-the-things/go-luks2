// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package integrity

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/device"
)

// TestDataFormatterRegistry covers the hook pkg/dmcrypt registers: with no
// formatter FormatData refuses with ErrUnsupported, a registered formatter
// receives the call, and SetDataFormatter returns the one it replaced.
func TestDataFormatterRegistry(t *testing.T) {
	saved := SetDataFormatter(nil)
	t.Cleanup(func() { SetDataFormatter(saved) })

	if HasDataFormatter() {
		t.Fatal("HasDataFormatter() = true after clearing the registry")
	}
	err := FormatData(context.Background(), "vol", "key")
	if !errors.Is(err, device.ErrUnsupported) {
		t.Fatalf("FormatData with no formatter: err = %v, want ErrUnsupported", err)
	}

	sentinel := errors.New("formatter called")
	var gotVolume, gotKey any
	first := DataFormatter(func(_ context.Context, volume, key any) error {
		gotVolume, gotKey = volume, key
		return sentinel
	})
	if prev := SetDataFormatter(first); prev != nil {
		t.Fatal("SetDataFormatter on an empty registry returned a previous formatter")
	}
	if !HasDataFormatter() {
		t.Fatal("HasDataFormatter() = false after registering a formatter")
	}
	if err := FormatData(context.Background(), "vol", "key"); !errors.Is(err, sentinel) {
		t.Fatalf("FormatData: err = %v, want the formatter's error", err)
	}
	if gotVolume != "vol" || gotKey != "key" {
		t.Fatalf("formatter got (%v, %v), want (vol, key)", gotVolume, gotKey)
	}

	prev := SetDataFormatter(nil)
	if prev == nil {
		t.Fatal("SetDataFormatter(nil) did not return the registered formatter")
	}
	if err := prev(context.Background(), nil, nil); !errors.Is(err, sentinel) {
		t.Fatalf("returned formatter: err = %v, want the registered one", err)
	}
	if HasDataFormatter() {
		t.Fatal("HasDataFormatter() = true after SetDataFormatter(nil)")
	}
}
