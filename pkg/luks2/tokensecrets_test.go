// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/volkey"
	"github.com/jeremyhahn/go-luks2/pkg/keyprovider"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// binaryHeaderSize is the binary header in front of each copy's JSON area.
const binaryHeaderSize = 4096

// tokenSecret is a value no token may hold, under a name a failure can print
// without printing the value.
type tokenSecret struct {
	name  string
	value []byte
}

// secretEncodings are the forms a secret is searched for in.
var secretEncodings = []struct {
	name   string
	encode func([]byte) []byte
}{
	{"raw", bytes.Clone},
	{"lower-case hex", func(b []byte) []byte { return []byte(hex.EncodeToString(b)) }},
	{"upper-case hex", func(b []byte) []byte { return []byte(strings.ToUpper(hex.EncodeToString(b))) }},
	{"base64", func(b []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(b)) }},
	{"unpadded base64", func(b []byte) []byte { return []byte(base64.RawStdEncoding.EncodeToString(b)) }},
	{"URL base64", func(b []byte) []byte { return []byte(base64.URLEncoding.EncodeToString(b)) }},
	{"unpadded URL base64", func(b []byte) []byte { return []byte(base64.RawURLEncoding.EncodeToString(b)) }},
}

// headerJSONAreas returns the raw JSON area of both header copies of the
// image at path.
func headerJSONAreas(t *testing.T, path string) map[string][]byte {
	t.Helper()
	hdr, _, err := readPrimaryForTest(path)
	if err != nil {
		t.Fatalf("reading the header failed: %v", err)
	}
	size := int64(hdr.HeaderSize)
	areas := map[string][]byte{}
	for i, name := range []string{"primary", "secondary"} {
		area := make([]byte, size-binaryHeaderSize)
		if err := readAtForTest(path, area, int64(i)*size+binaryHeaderSize); err != nil {
			t.Fatalf("reading the %s JSON area failed: %v", name, err)
		}
		areas[name] = area
	}
	return areas
}

// encodingsIn names the encodings of secret that occur in area.
func encodingsIn(area, secret []byte) []string {
	var found []string
	for _, e := range secretEncodings {
		if bytes.Contains(area, e.encode(secret)) {
			found = append(found, e.name)
		}
	}
	return found
}

// volumeKeyBytes copies the volume key out of k.
func volumeKeyBytes(t *testing.T, k *luks2.Key) []byte {
	t.Helper()
	var out []byte
	if err := volkey.Borrow("test", k, func(b []byte) error { out = bytes.Clone(b); return nil }); err != nil {
		t.Fatalf("borrowing the volume key failed: %v", err)
	}
	if len(out) == 0 {
		t.Fatal("the volume key is empty, so a search for it means nothing")
	}
	return out
}

// enrollRecoveryKey records a systemd-recovery token and returns the recovery
// key's text and the random bytes the text renders.
func enrollRecoveryKey(t *testing.T, v *luks2.Volume, key *luks2.Key) (luks2.Enrollment, []tokenSecret) {
	t.Helper()
	rk, err := luks2.NewRecoveryKey()
	if err != nil {
		t.Fatalf("NewRecoveryKey failed: %v", err)
	}
	t.Cleanup(rk.Destroy)
	var text bytes.Buffer
	if _, err := rk.WriteTo(&text); err != nil {
		t.Fatalf("WriteTo failed: %v", err)
	}
	random, err := hex.DecodeString(strings.ReplaceAll(text.String(), "-", ""))
	if err != nil {
		t.Fatal("the recovery key's text is not dashed hex")
	}
	enrollment, err := v.AddRecoveryKey(context.Background(), key, rk, luks2.KeyslotParams{KDF: seamKDF()})
	if err != nil {
		t.Fatalf("AddRecoveryKey failed: %v", err)
	}
	return enrollment, []tokenSecret{{"recovery key text", text.Bytes()}, {"recovery key bytes", random}}
}

// enrollFIDO2 records a systemd-fido2 token through its provider and returns
// the authenticator's secret and the passphrase enrolled from it.
func enrollFIDO2(t *testing.T, v *luks2.Volume, key *luks2.Key) (luks2.Enrollment, []tokenSecret) {
	t.Helper()
	secret := bytes.Repeat([]byte{0xa5, 0x3c}, keyprovider.SecretLength/2)
	passphrase := base64.StdEncoding.EncodeToString(secret)
	salt, err := keyprovider.NewFIDO2Salt()
	if err != nil {
		t.Fatalf("NewFIDO2Salt failed: %v", err)
	}
	// The secret is the fifth line of the assertion.
	helper := writeHelper(t, "fido2-assert", "hash\nrp\nauthdata\nsignature\n"+passphrase+"\n")
	p, err := keyprovider.NewFIDO2(keyprovider.FIDO2Params{
		CredentialID: []byte("credential-id"),
		Salt:         salt,
		UserPresence: true,
	}, keyprovider.WithFIDO2Tools("", helper), keyprovider.WithDevice("/dev/hidraw0"))
	if err != nil {
		t.Fatalf("NewFIDO2 failed: %v", err)
	}
	enrollment, err := v.Enroll(context.Background(), key, p, luks2.KeyslotParams{KDF: seamKDF()})
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	return enrollment, []tokenSecret{{"FIDO2 secret", secret}, {"FIDO2 passphrase", []byte(passphrase)}}
}

// TestWrittenTokensHoldNoSecrets writes each token type this library builds
// and fails if the raw header JSON holds the volume's passphrase, the enrolled
// credential or the volume key. A token type the library starts to write needs
// a case here.
func TestWrittenTokensHoldNoSecrets(t *testing.T) {
	tests := []struct {
		tokenType string
		enroll    func(*testing.T, *luks2.Volume, *luks2.Key) (luks2.Enrollment, []tokenSecret)
	}{
		{luks2.TokenTypeRecovery, enrollRecoveryKey},
		{keyprovider.TokenTypeFIDO2, enrollFIDO2},
	}
	for _, tt := range tests {
		t.Run(tt.tokenType, func(t *testing.T) {
			v := seamVolume(t)
			key := seamUnlock(t, v, seamPassphrase)
			enrollment, secrets := tt.enroll(t, v, key)
			secrets = append(secrets,
				tokenSecret{"passphrase", []byte(seamPassphrase)},
				tokenSecret{"volume key", volumeKeyBytes(t, key)})

			h, err := v.Header(context.Background())
			if err != nil {
				t.Fatalf("Header failed: %v", err)
			}
			if got := h.Tokens()[enrollment.Token].Type; got != tt.tokenType {
				t.Fatalf("token %d has type %q, want %q", enrollment.Token, got, tt.tokenType)
			}

			for name, area := range headerJSONAreas(t, v.Path()) {
				if !bytes.Contains(area, []byte(`"`+tt.tokenType+`"`)) {
					t.Fatalf("the %s JSON area does not hold the token", name)
				}
				for _, s := range secrets {
					if found := encodingsIn(area, s.value); len(found) != 0 {
						t.Errorf("the %s JSON area holds the %s as %v", name, s.name, found)
					}
				}
			}
		})
	}
}

// TestTokenSecretSearchFindsAPlantedSecret shows that the search above finds a
// secret in every encoding. A caller's own token carries the secret, which
// also shows that such a token is stored as given.
func TestTokenSecretSearchFindsAPlantedSecret(t *testing.T) {
	v := seamVolume(t)
	for i, e := range secretEncodings {
		t.Run(e.name, func(t *testing.T) {
			// A new secret for each encoding, so an earlier one cannot be what
			// is found. Its base64 is padded and differs between the alphabets.
			secret := []byte("???~~~plant-" + string(rune('a'+i)))
			std := base64.StdEncoding.EncodeToString(secret)
			if !strings.HasSuffix(std, "=") || std == base64.URLEncoding.EncodeToString(secret) {
				t.Fatal("the planted secret does not tell the base64 encodings apart")
			}
			for name, area := range headerJSONAreas(t, v.Path()) {
				if found := encodingsIn(area, secret); len(found) != 0 {
					t.Fatalf("the %s JSON area holds the secret as %v before it was planted", name, found)
				}
			}

			member, err := json.Marshal(string(e.encode(secret)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := v.AddToken(context.Background(), luks2.Token{
				Type:    "x-planted",
				Members: map[string]json.RawMessage{"x-secret": member},
			}); err != nil {
				t.Fatalf("AddToken failed: %v", err)
			}
			for name, area := range headerJSONAreas(t, v.Path()) {
				if found := encodingsIn(area, secret); !slices.Contains(found, e.name) {
					t.Errorf("the %s JSON area holds the secret as %s, and the search found %v", name, e.name, found)
				}
			}
		})
	}
}
