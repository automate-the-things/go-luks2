// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/errs"
)

func TestIntegrityTypeNameMapsCryptsetupSpelling(t *testing.T) {
	for in, want := range map[string]string{
		"":             "",
		"hmac-sha256":  "hmac(sha256)",
		"hmac-sha512":  "hmac(sha512)",
		"hmac(sha256)": "hmac(sha256)",
		"aead":         "aead",
		"hmac-":        "hmac-",
	} {
		if got := integrityTypeName(in); got != want {
			t.Errorf("integrityTypeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRunCreateIntegrityRefusesAFileVolumeBeforeCreatingIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vol.luks")
	e, _, _, _, _ := newTestEnv(&bytes.Buffer{})

	err := runCreate(context.Background(), e, []string{"--integrity", "hmac-sha256", path, "16M"})
	if !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("runCreate --integrity on a file: err = %v, want ErrInvalidArgument", err)
	}
	if !strings.Contains(err.Error(), "block device") {
		t.Errorf("err = %v, want it to name the block-device requirement", err)
	}
	if _, statErr := os.Stat(path); statErr == nil {
		t.Error("no file should have been created")
	}
}

func TestCreateUsageNamesIntegrity(t *testing.T) {
	if !strings.Contains(createUsage, "--integrity") {
		t.Error("create usage does not document --integrity")
	}
}
