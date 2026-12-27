// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package interop_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// cancelOurRotation starts this library's rotation on device under resilience
// (empty for the default), rebinding keyslot 0, and cancels it once a third of
// the data is done. It fails the test unless a reencryption is left behind.
func cancelOurRotation(t *testing.T, device, resilience string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v, err := luks2.Open(ctx, device)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = v.Close() }()
	key, err := v.Unlock(ctx, reencryptPass(t))
	if err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	defer key.Destroy()
	newKey, err := v.Reencrypt(ctx, key, luks2.ReencryptParams{
		Resilience: resilience,
		Keyslots:   []luks2.ReencryptKeyslot{{Slot: 0, Pass: reencryptPass(t)}},
		Progress: func(p luks2.ReencryptProgress) {
			if p.Done >= p.Total/3 {
				cancel()
			}
		},
	})
	if newKey != nil {
		newKey.Destroy()
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Reencrypt canceled part way: %v, want context.Canceled", err)
	}
	if !inReencryption(t, device) {
		t.Fatal("the canceled rotation left no reencryption; the test would measure nothing")
	}
}

// TestInteropWeOpenWhatCryptsetupFinished: this library's rotation is canceled
// part way, cryptsetup reencrypt --resume-only finishes it, and this library
// then opens the volume with the rebound passphrase and reads the plaintext:
// its start was rewritten by this library, its end by cryptsetup.
func TestInteropWeOpenWhatCryptsetupFinished(t *testing.T) {
	for _, tc := range []struct{ name, resilience string }{
		{"default", ""},
		{"journal", luks2.ReencryptResilienceJournal},
		{"none", luks2.ReencryptResilienceNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The 1 MiB keyslots area and 512-byte sectors cut the run into
			// several zones. With the default area one checksum zone covers
			// the volume and the run ends before the cancel is seen.
			loopDev, plaintext := reencryptVolume(t, "reenc-finish-"+tc.name, 64, "--sector-size", "512", "--luks2-keyslots-size", "1048576")
			cancelOurRotation(t, loopDev, tc.resilience)

			if out, ok := cryptsetupWithStdin(t, fipsImportPassphrase, "reencrypt", "--resume-only", "--batch-mode", loopDev); !ok {
				t.Fatalf("cryptsetup reencrypt --resume-only refused this library's run:\n%s", out)
			}
			if inReencryption(t, loopDev) {
				t.Fatal("cryptsetup left the volume in reencryption")
			}

			// Unlock is luks2.Open, (*Volume).Unlock and dmcrypt.Activate,
			// with the mapping recorded in the run ledger.
			volume := runVolume(t, "reenc-finish-read-"+tc.name)
			defer releaseVolume(t, volume)
			if err := Unlock(loopDev, []byte(fipsImportPassphrase), volume); err != nil {
				t.Fatalf("this library does not open the volume cryptsetup finished: %v", err)
			}
			plaintext.assertReads(t, volume, "this library, after cryptsetup finished its rotation")
			lockWithRetry(t, volume)
		})
	}
}
