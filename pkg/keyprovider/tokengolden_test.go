// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package keyprovider

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// TestTokenGoldenSystemdFIDO2 pins, byte for byte, the systemd-fido2 token
// this library writes into the header's tokens object. The token is built by
// fido2Token and taken through the path Volume.AddToken writes it by: the
// public token's JSON decoded into the header token (toLegacyToken), which
// the header writer encodes. A deliberate change is recorded with
// make api-baseline (LUKS2_SURFACE_UPDATE=1 rewrites the golden).
func TestTokenGoldenSystemdFIDO2(t *testing.T) {
	token := fido2Token(FIDO2Params{
		RelyingParty:     "io.systemd.cryptsetup",
		CredentialID:     []byte("fixed-credential-id-0123456789"),
		Salt:             []byte("fixed-salt-0123456789abcdef0123"),
		UserPresence:     true,
		UserVerification: false,
		ClientPIN:        true,
	})
	token.Keyslots = []int{0}

	public, err := token.MarshalJSON()
	if err != nil {
		t.Fatalf("marshal token: %v", err)
	}
	var header luks2.LegacyToken
	if err := json.Unmarshal(public, &header); err != nil {
		t.Fatalf("decode header token: %v", err)
	}
	got, err := json.Marshal(&header)
	if err != nil {
		t.Fatalf("marshal header token: %v", err)
	}

	path := filepath.Join("testdata", "tokens", "systemd-fido2.json")
	if os.Getenv("LUKS2_SURFACE_UPDATE") != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		return
	}
	want, err := os.ReadFile(path) // #nosec G304 -- fixed testdata path
	if err != nil {
		t.Fatalf("read golden (record it: make api-baseline): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("systemd-fido2 token changed (incompatible unless recorded with make api-baseline):\ngot  %s\nwant %s", got, want)
	}
}
