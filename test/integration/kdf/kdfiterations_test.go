// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package kdf_test

import (
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/kdf"
	"github.com/jeremyhahn/go-luks2/test/internal/harness"
)

// TestChangeKeyRaisesABelowFloorCostRatherThanRefusing: ChangeKey raises a below-floor PBKDF2 count to internal/kdf.PBKDF2IterationFloor.
func TestChangeKeyRaisesABelowFloorCostRatherThanRefusing(t *testing.T) {
	harness.RequireCryptsetup(t)

	path := harness.CanonicalImage(t, "imported-weak.img")
	harness.FormatWithCryptsetupForced(t, path, kdf.MinPBKDF2Iterations)

	floor := kdf.PBKDF2FloorFor("sha512", kdf.CallerSuppliedCredential)

	_, before, err := harness.ReadHeader(path)
	if err != nil {
		t.Fatalf("ReadHeader failed: %v", err)
	}
	if got := before.Keyslots["0"].KDF.Iterations; got == nil || *got != kdf.MinPBKDF2Iterations {
		t.Fatalf("the fixture does not carry the below-floor count: %v", got)
	}
	if kdf.MinPBKDF2Iterations >= floor {
		t.Fatalf("the fixture's %d iterations are not below the sha512 floor of %d; this test measures nothing",
			kdf.MinPBKDF2Iterations, floor)
	}

	updated := []byte("the-replacement-credential")
	if err := harness.ChangeKey(path, []byte(harness.CanonicalPassphrase), updated, 0); err != nil {
		t.Fatalf("ChangeKey refused a container carrying a below-floor cost: %v", err)
	}

	_, after, err := harness.ReadHeader(path)
	if err != nil {
		t.Fatalf("ReadHeader failed: %v", err)
	}
	got := after.Keyslots["0"].KDF.Iterations
	if got == nil {
		t.Fatal("the keyslot has no iteration count after ChangeKey")
	}
	if *got != floor {
		t.Fatalf("ChangeKey wrote %d iterations, want the sha512 floor %d", *got, floor)
	}

	if err := harness.TestKey(path, updated); err != nil {
		t.Fatalf("the new passphrase does not open the volume after the cost was raised: %v", err)
	}
	if err := harness.TestKey(path, []byte(harness.CanonicalPassphrase)); err == nil {
		t.Fatal("the old passphrase still opens the volume")
	}
}
