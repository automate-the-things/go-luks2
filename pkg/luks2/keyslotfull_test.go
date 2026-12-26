// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/internal/errs"
)

// TestAddKeyslotOnAFullKeyslotTableFailsWithErrNoSpace fills all
// MaxKeyslots keyslots of an image and proves that AddKeyslot with no Slot
// refuses with ErrNoSpace for the full table (not for an exhausted keyslot
// area) and leaves every byte of the image as it was.
func TestAddKeyslotOnAFullKeyslotTableFailsWithErrNoSpace(t *testing.T) {
	defer parallel(t)()
	path := formattedVolumeImage(t, "keyslotfull.img", "", "")

	hdr, metadata, err := readHeaderForTest(path)
	if err != nil {
		t.Fatalf("ReadHeader failed: %v", err)
	}
	padKeyslots(t, metadata, MaxKeyslots)
	if err := writeHeaderInternal(path, hdr, metadata); err != nil {
		t.Fatalf("writeHeaderInternal refused %d keyslots: %v", MaxKeyslots, err)
	}

	v, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = v.Close() }()

	pass := newTestPassphrase(t)
	defer func() { _ = pass.Destroy() }()
	key, err := v.UnlockKeyslot(context.Background(), 0, pass)
	if err != nil {
		t.Fatalf("UnlockKeyslot(0) failed: %v", err)
	}
	defer key.Destroy()

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the image failed: %v", err)
	}

	newPass := newPassphraseEnclave(t, "a credential with no keyslot left")
	defer func() { _ = newPass.Destroy() }()
	info, err := v.AddKeyslot(context.Background(), key, newPass, KeyslotParams{
		KDF: KDFParams{Type: KDFPBKDF2, IterTime: time.Millisecond},
	})
	if err == nil {
		t.Fatalf("AddKeyslot on a full keyslot table succeeded with slot %d", info.ID)
	}
	if !errors.Is(err, ErrNoSpace) {
		t.Fatalf("AddKeyslot = %v, want ErrNoSpace", err)
	}
	// The keyslot area running out is ErrNoSpace too; only the Detail tells
	// the full table apart from it.
	if !hasDetail(err, "no available keyslots") {
		t.Fatalf("AddKeyslot = %v, want the full-table refusal \"no available keyslots\"", err)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the image failed: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Error("AddKeyslot on a full keyslot table changed the image")
	}
}

// hasDetail reports whether an *errs.Error with the given Detail is in err's
// chain.
func hasDetail(err error, detail string) bool {
	for err != nil {
		var e *errs.Error
		if !errors.As(err, &e) {
			return false
		}
		if e.Detail == detail {
			return true
		}
		err = e.Err
	}
	return false
}
