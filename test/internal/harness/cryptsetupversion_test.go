// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package harness

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestCheckCryptsetupVersion(t *testing.T) {
	for _, out := range []string{
		"cryptsetup " + CryptsetupVersion + "\n",
		"cryptsetup " + CryptsetupVersion + " flags: UDEV BLKID KEYRING KERNEL_CAPI \n",
	} {
		if err := checkCryptsetupVersion(out); err != nil {
			t.Errorf("checkCryptsetupVersion(%q) = %v", out, err)
		}
	}

	for out, got := range map[string]string{
		"cryptsetup 2.8.0 flags: UDEV\n":              `"2.8.0"`,
		"cryptsetup " + CryptsetupVersion + "0\n":     `"` + CryptsetupVersion + `0"`,
		"cryptsetup " + CryptsetupVersion + "-rc1 \n": `"` + CryptsetupVersion + `-rc1"`,
		"cryptsetup\n":    `"cryptsetup"`,
		"not found 2.7.5": `"not found 2.7.5"`,
		"":                `""`,
	} {
		err := checkCryptsetupVersion(out)
		if !errors.Is(err, ErrCryptsetupVersion) {
			t.Errorf("checkCryptsetupVersion(%q) = %v, want ErrCryptsetupVersion", out, err)
			continue
		}
		if msg := err.Error(); !strings.Contains(msg, "installed "+got) || !strings.Contains(msg, `stated "`+CryptsetupVersion+`"`) {
			t.Errorf("checkCryptsetupVersion(%q) = %q, want both versions named", out, msg)
		}
	}
}

func TestRequireCryptsetupVersionReportsAMissingCryptsetup(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if err := RequireCryptsetupVersion(); !errors.Is(err, ErrCryptsetupVersion) {
		t.Fatalf("RequireCryptsetupVersion with no cryptsetup = %v, want ErrCryptsetupVersion", err)
	}
}

// cryptsetupVersionPattern matches a cryptsetup release named in prose.
var cryptsetupVersionPattern = regexp.MustCompile(`(?i)\bcryptsetup\s+v?(\d+\.\d+(?:\.\d+)*)`)

// TestTheInteropPagesNameTheMeasuredCryptsetup keeps the pages that state
// what the matrix ran against on the version the interop run requires.
func TestTheInteropPagesNameTheMeasuredCryptsetup(t *testing.T) {
	for _, page := range []string{"architecture.md", "engineering.md"} {
		text, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "cryptsetup-interop", page)) // #nosec G304 -- a fixed page of this repository
		if err != nil {
			t.Fatal(err)
		}
		named := cryptsetupVersionPattern.FindAllStringSubmatch(string(text), -1)
		if len(named) == 0 {
			t.Errorf("%s names no cryptsetup version, want %s", page, CryptsetupVersion)
		}
		for _, m := range named {
			if m[1] != CryptsetupVersion {
				t.Errorf("%s names %q, but the matrix runs against cryptsetup %s", page, m[0], CryptsetupVersion)
			}
		}
	}
}
