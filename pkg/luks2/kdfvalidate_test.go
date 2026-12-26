// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2

import (
	"bytes"
	"context"
	"crypto"
	"crypto/fips140"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/internal/fips"
	"github.com/jeremyhahn/go-luks2/internal/header"
)

// countingProvider counts how often Enroll turns to the provider.
type countingProvider struct {
	fakeKeyProvider
	tokens, passphrases int
}

func (p *countingProvider) Token() Token {
	p.tokens++
	return p.fakeKeyProvider.Token()
}

func (p *countingProvider) Passphrase(ctx context.Context) (enclave.ByteAccess, error) {
	p.passphrases++
	return p.fakeKeyProvider.Passphrase(ctx)
}

// publicKinds is the public kinds err matches, in a fixed order; two calls
// that report the same kind give the same list.
func publicKinds(err error) string {
	var kinds []string
	for _, k := range []struct {
		name string
		kind error
	}{
		{"ErrInvalidArgument", ErrInvalidArgument},
		{"ErrUnsupported", ErrUnsupported},
		{"ErrFIPSNotApproved", ErrFIPSNotApproved},
		{"ErrKDFCalibration", ErrKDFCalibration},
	} {
		if errors.Is(err, k.kind) {
			kinds = append(kinds, k.name)
		}
	}
	return strings.Join(kinds, " ")
}

// openForKDFTest opens a formatted image and recovers its key.
func openForKDFTest(t *testing.T, path string) (*Volume, *Key, enclave.ByteAccess) {
	t.Helper()
	v, err := Open(context.Background(), path, withTestSys(testVolumeSys()))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	t.Cleanup(func() { _ = v.Close() })
	pass := newTestPassphrase(t)
	t.Cleanup(func() { _ = pass.Destroy() })
	key, err := v.Unlock(context.Background(), pass)
	if err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	t.Cleanup(key.Destroy)
	return v, key, pass
}

// TestEveryKDFCallRefusesTheSameParams: Validate, Format, AddKeyslot,
// ChangeKeyslot and Enroll refuse a bad KDFParams with the same public kinds,
// in and outside FIPS mode, write nothing, and Enroll never asks its provider.
func TestEveryKDFCallRefusesTheSameParams(t *testing.T) {
	defer parallel(t)()
	const (
		invalid     = "ErrInvalidArgument"
		unsupported = "ErrUnsupported"
		notApproved = "ErrFIPSNotApproved"
		calibration = "ErrInvalidArgument ErrKDFCalibration"
	)
	pb := func(p KDFParams) KDFParams {
		p.Type = KDFPBKDF2
		return p
	}
	rows := []struct {
		name     string
		p        KDFParams
		want     string // outside FIPS mode
		wantFIPS string // in FIPS mode; empty: want
		// callerFloorOnly: a count KDFParams.Validate accepts, because
		// AddRecoveryKey does.
		callerFloorOnly bool
	}{
		{name: "unknown type", p: KDFParams{Type: "scrypt"}, want: unsupported},
		{name: "sha1", p: pb(KDFParams{Hash: crypto.SHA1}), want: "ErrInvalidArgument ErrUnsupported", wantFIPS: "ErrUnsupported ErrFIPSNotApproved"},
		{name: "sha1 with argon2id", p: KDFParams{Type: KDFArgon2id, Hash: crypto.SHA1}, want: "ErrInvalidArgument ErrUnsupported", wantFIPS: "ErrUnsupported ErrFIPSNotApproved"},
		{name: "unsupported hash, calibrated", p: pb(KDFParams{Hash: crypto.SHA224}), want: unsupported},
		{name: "unsupported hash, counted", p: pb(KDFParams{Hash: crypto.SHA3_256, Iterations: 1_000_000}), want: unsupported},
		{name: "unapproved unsupported hash", p: pb(KDFParams{Hash: crypto.MD5}), want: unsupported, wantFIPS: notApproved},
		{name: "negative count", p: pb(KDFParams{Iterations: -1}), want: invalid},
		{name: "count 1", p: pb(KDFParams{Iterations: 1}), want: invalid},
		{name: "count 999", p: pb(KDFParams{Iterations: 999}), want: invalid},
		{name: "count 1000", p: pb(KDFParams{Iterations: 1000}), want: invalid, callerFloorOnly: true},
		{name: "sha256 count under its floor", p: pb(KDFParams{Iterations: 599_999}), want: invalid, callerFloorOnly: true},
		{name: "sha384 count under its floor", p: pb(KDFParams{Hash: crypto.SHA384, Iterations: 209_999}), want: invalid, callerFloorOnly: true},
		{name: "sha512 count under its floor", p: pb(KDFParams{Hash: crypto.SHA512, Iterations: 209_999}), want: invalid, callerFloorOnly: true},
		{name: "count over the ceiling", p: pb(KDFParams{Iterations: header.MaxKDFIterations + 1}), want: invalid},
		{name: "negative IterTime", p: pb(KDFParams{IterTime: -time.Second}), want: calibration},
		{name: "negative IterTime under 1 ms", p: pb(KDFParams{IterTime: -500 * time.Microsecond}), want: calibration},
		{name: "IterTime over 600 s", p: pb(KDFParams{IterTime: 600_001 * time.Millisecond}), want: calibration},
		{name: "argon2 memory under the floor", p: KDFParams{MemoryKiB: minArgon2MemoryKB - 1}, want: invalid, wantFIPS: notApproved},
		{name: "argon2 time over the ceiling", p: KDFParams{Type: KDFArgon2i, Time: header.MaxArgon2Time + 1}, want: invalid, wantFIPS: notApproved},
		{name: "negative argon2 parallelism", p: KDFParams{Parallel: -1}, want: invalid, wantFIPS: notApproved},
	}

	path := formattedVolumeImage(t, "kdf-refusals.img", "", "")
	v, key, pass := openForKDFTest(t, path)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	for _, tt := range rows {
		for _, mode := range []fips.Mode{false, true} {
			name, want := tt.name, tt.want
			if mode {
				name += "/FIPS"
				if tt.wantFIPS != "" {
					want = tt.wantFIPS
				}
			}
			t.Run(name, func(t *testing.T) {
				policy := func() fips.Mode { return mode }
				v.sys.fipsMode = policy
				kp := KeyslotParams{KDF: tt.p}
				provider := &countingProvider{fakeKeyProvider: fakeKeyProvider{credential: []byte("never asked for")}}

				_, addErr := v.AddKeyslot(ctx, key, pass, kp)
				_, changeErr := v.ChangeKeyslot(ctx, key, pass, kp)
				_, enrollErr := v.Enroll(ctx, key, provider, kp)
				for _, call := range []struct {
					name string
					err  error
				}{
					{"FormatParams.Validate", FormatParams{KDF: tt.p}.validateWith(policy)},
					{"Format", v.Format(ctx, pass, FormatParams{KDF: tt.p})},
					{"AddKeyslot", addErr},
					{"ChangeKeyslot", changeErr},
					{"Enroll", enrollErr},
				} {
					if got := publicKinds(call.err); call.err == nil || got != want {
						t.Errorf("%s = %v (kinds %q), want kinds %q", call.name, call.err, got, want)
					}
				}

				// KDFParams.Validate's own judgment, under this mode.
				got := tt.p.validateWith(policy, libraryGeneratedCredential)
				if tt.callerFloorOnly {
					if got != nil {
						t.Errorf("KDFParams.Validate = %v, want nil: AddRecoveryKey takes this count", got)
					}
				} else if kinds := publicKinds(got); got == nil || kinds != want {
					t.Errorf("KDFParams.Validate = %v (kinds %q), want kinds %q", got, kinds, want)
				}
				if bool(mode) == fips140.Enabled() {
					if public := tt.p.Validate(); publicKinds(public) != publicKinds(got) || (public == nil) != (got == nil) {
						t.Errorf("the exported Validate = %v, want %v", public, got)
					}
				}

				if provider.tokens != 0 || provider.passphrases != 0 {
					t.Errorf("Enroll asked the provider (%d Token, %d Passphrase calls) before it refused", provider.tokens, provider.passphrases)
				}
				after, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(before, after) {
					t.Fatal("a refused call changed the image")
				}
			})
		}
	}
}

// TestKDFParamsPBKDF2FieldsDoNotJudgeArgon2: the PBKDF2-only fields are
// ignored for an Argon2 KDF, and IterTime is ignored when Iterations is set.
func TestKDFParamsPBKDF2FieldsDoNotJudgeArgon2(t *testing.T) {
	off := forceNonFIPSPolicy(t)
	for _, p := range []KDFParams{
		{Type: KDFArgon2id, Hash: crypto.SHA224},
		{Type: KDFArgon2id, Iterations: 1},
		{Type: KDFArgon2id, IterTime: -time.Second},
		{Type: KDFPBKDF2, Iterations: 600_000, IterTime: -time.Second},
		{Type: KDFPBKDF2, IterTime: 600*time.Second + 500*time.Microsecond},
	} {
		if err := p.validateWith(off, callerSuppliedCredential); err != nil {
			t.Errorf("validateWith on %+v = %v, want nil", p, err)
		}
	}
	// FIPS mode defaults an empty type to SHA-512, whose floor is lower than SHA-256's.
	if err := (KDFParams{Iterations: 210_000}).validateWith(forceFIPSPolicy(t), callerSuppliedCredential); err != nil {
		t.Errorf("the FIPS default at SHA-512's floor = %v, want nil", err)
	}
}

// TestEnrollRefusesAnInvalidPriorityBeforeTheProvider: the priority needs no credential to judge.
func TestEnrollRefusesAnInvalidPriorityBeforeTheProvider(t *testing.T) {
	defer parallel(t)()
	v, key, _ := openForKDFTest(t, formattedVolumeImage(t, "enroll-priority.img", "", ""))
	provider := &countingProvider{fakeKeyProvider: fakeKeyProvider{credential: []byte("never asked for")}}
	kp := cheapKeyslotParams()
	kp.Priority = Priority(99)
	if _, err := v.Enroll(context.Background(), key, provider, kp); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Enroll = %v, want ErrInvalidArgument", err)
	}
	if provider.tokens != 0 || provider.passphrases != 0 {
		t.Fatalf("Enroll asked the provider (%d Token, %d Passphrase calls) before it refused", provider.tokens, provider.passphrases)
	}
}

// TestAddRecoveryKeyTakesTheCountValidateAccepts: 1000 iterations pass both.
func TestAddRecoveryKeyTakesTheCountValidateAccepts(t *testing.T) {
	defer parallel(t)()
	v, key, _ := openForKDFTest(t, formattedVolumeImage(t, "recovery-1000.img", "", ""))
	p := KDFParams{Type: KDFPBKDF2, Iterations: 1000}
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate = %v, want nil", err)
	}
	rk, err := NewRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	defer rk.Destroy()
	enrollment, err := v.AddRecoveryKey(context.Background(), key, rk, KeyslotParams{KDF: p})
	if err != nil {
		t.Fatalf("AddRecoveryKey = %v, want nil", err)
	}
	if got := enrollment.Keyslot.KDF.Iterations; got != 1000 {
		t.Fatalf("Iterations = %d, want 1000", got)
	}
}

// TestIterTimeUnderAMillisecondIsAOneMillisecondTarget: every call that
// calibrates targets 1 ms, not the 2 s default. The calibration floor follows
// the target, so a 2 s target can write no fewer than 210,000 iterations.
func TestIterTimeUnderAMillisecondIsAOneMillisecondTarget(t *testing.T) {
	defer parallel(t)()
	ctx := context.Background()
	p := KDFParams{Type: KDFPBKDF2, Hash: crypto.SHA512, IterTime: 500 * time.Microsecond}
	newVolume := func(t *testing.T) (*Volume, *Key, enclave.ByteAccess) {
		return openForKDFTest(t, formattedVolumeImage(t, "submillisecond.img", "", ""))
	}
	calls := map[string]func(t *testing.T) KeyslotInfo{
		"Format": func(t *testing.T) KeyslotInfo {
			v, _, pass := newVolume(t)
			if err := v.Format(ctx, pass, FormatParams{KDF: p}); err != nil {
				t.Fatal(err)
			}
			return lastKeyslot(t, v)
		},
		"AddKeyslot": func(t *testing.T) KeyslotInfo {
			v, key, pass := newVolume(t)
			info, err := v.AddKeyslot(ctx, key, pass, KeyslotParams{KDF: p})
			if err != nil {
				t.Fatal(err)
			}
			return info
		},
		"ChangeKeyslot": func(t *testing.T) KeyslotInfo {
			v, key, pass := newVolume(t)
			info, err := v.ChangeKeyslot(ctx, key, pass, KeyslotParams{KDF: p})
			if err != nil {
				t.Fatal(err)
			}
			return info
		},
		"Enroll": func(t *testing.T) KeyslotInfo {
			v, key, _ := newVolume(t)
			enrollment, err := v.Enroll(ctx, key, &fakeKeyProvider{credential: []byte("an enrolled credential")}, KeyslotParams{KDF: p})
			if err != nil {
				t.Fatal(err)
			}
			return enrollment.Keyslot
		},
		"MigrateToFIPS": func(t *testing.T) KeyslotInfo {
			if fips140.Enabled() {
				t.Skip("MigrateToFIPS runs only outside FIPS mode")
			}
			v, err := Open(ctx, argon2VolumeImage(t, "submillisecond-migrate.img"), withTestSys(testVolumeSys()))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = v.Close() }()
			pass := newTestPassphrase(t)
			defer func() { _ = pass.Destroy() }()
			if _, err := v.MigrateToFIPS(ctx, pass, MigrateParams{KDF: KDFParams{Hash: p.Hash, IterTime: p.IterTime}}); err != nil {
				t.Fatal(err)
			}
			return lastKeyslot(t, v)
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			if got := call(t).KDF; got.Type != KDFPBKDF2 || got.Iterations < minPBKDF2Iterations || got.Iterations >= 210_000 {
				t.Errorf("KDF = %+v, want PBKDF2 calibrated to 1 ms, under the 210,000 a 2 s target never goes below", got)
			}
		})
	}
}

// lastKeyslot is the keyslot with the highest id on v's device.
func lastKeyslot(t *testing.T, v *Volume) KeyslotInfo {
	t.Helper()
	_, metadata, err := readHeaderForTest(v.path)
	if err != nil {
		t.Fatal(err)
	}
	slots, _ := listKeyslotsFrom(metadata)
	if len(slots) == 0 {
		t.Fatal("the volume has no keyslot")
	}
	return slices.MaxFunc(slots, func(a, b KeyslotInfo) int { return a.ID - b.ID })
}

// TestIterTimeMs pins the conversion: truncation, except that nothing nonzero becomes the default.
func TestIterTimeMs(t *testing.T) {
	for d, want := range map[time.Duration]int{
		0:                                      0,
		1:                                      1,
		999 * time.Microsecond:                 1,
		time.Millisecond:                       1,
		1999 * time.Microsecond:                1,
		-1:                                     -1,
		-1999 * time.Microsecond:               -1,
		600*time.Second + 500*time.Microsecond: 600_000,
	} {
		if got := iterTimeMs(d); got != want {
			t.Errorf("iterTimeMs(%v) = %d, want %d", d, got, want)
		}
	}
}

// TestFormatParamsRefusalsNameTheField: Validate and Format refuse the same
// values, with an *Error whose Detail names the field and the value.
func TestFormatParamsRefusalsNameTheField(t *testing.T) {
	defer parallel(t)()
	path := formattedVolumeImage(t, "format-refusals.img", "", "")
	v, _, pass := openForKDFTest(t, path)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, want, wantFIPS string
		p                    FormatParams
		detail               []string
	}{
		{"KeySize", "ErrInvalidArgument", "", FormatParams{KeySize: 384}, []string{"KeySize", "384"}},
		{"SectorSize", "ErrInvalidArgument", "", FormatParams{SectorSize: 1024}, []string{"SectorSize", "1024"}},
		{"MetadataSize", "ErrInvalidArgument", "", FormatParams{MetadataSize: 20000}, []string{"MetadataSize", "20000"}},
		{"Hash SHA-1", "ErrInvalidArgument ErrUnsupported", "ErrUnsupported ErrFIPSNotApproved", FormatParams{Hash: crypto.SHA1}, []string{"sha1"}},
		{"Hash SHA-384", "ErrUnsupported", "", FormatParams{Hash: crypto.SHA384}, nil},
	} {
		for _, mode := range []fips.Mode{false, true} {
			want := tt.want
			if bool(mode) && tt.wantFIPS != "" {
				want = tt.wantFIPS
			}
			policy := func() fips.Mode { return mode }
			v.sys.fipsMode = policy
			for call, err := range map[string]error{
				"Validate": tt.p.validateWith(policy),
				"Format":   v.Format(context.Background(), pass, tt.p),
			} {
				if got := publicKinds(err); err == nil || got != want {
					t.Errorf("%s, FIPS %v: %s = %v (kinds %q), want kinds %q", tt.name, mode, call, err, got, want)
				}
				var e *Error
				if !errors.As(err, &e) {
					t.Errorf("%s: %s = %v, want an *Error", tt.name, call, err)
					continue
				}
				for _, part := range tt.detail {
					if !strings.Contains(err.Error(), part) || (call == "Validate" && !strings.Contains(e.Detail, part)) {
						t.Errorf("%s: %s = %v (Detail %q), want it to name %q", tt.name, call, err, e.Detail, part)
					}
				}
			}
		}
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("a refused Format changed the image")
	}
}
