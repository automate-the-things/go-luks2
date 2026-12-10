// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// TestTokenGoldenSystemdRecovery pins, byte for byte, the systemd-recovery
// token this library writes into the header's tokens object: the record
// AddRecoveryKey builds, encoded the way the header writer encodes a token.
// A deliberate change is recorded with make api-baseline
// (LUKS2_SURFACE_UPDATE=1 rewrites the golden).
func TestTokenGoldenSystemdRecovery(t *testing.T) {
	record := *recoveryToken()
	record.Keyslots = []string{strconv.Itoa(1)}

	got, err := json.Marshal(&record)
	if err != nil {
		t.Fatalf("marshal token: %v", err)
	}

	path := filepath.Join("testdata", "tokens", "systemd-recovery.json")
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
		t.Errorf("systemd-recovery token changed (incompatible unless recorded with make api-baseline):\ngot  %s\nwant %s", got, want)
	}
}
