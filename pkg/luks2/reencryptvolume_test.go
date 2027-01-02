// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/fips"
	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/internal/secret"
	"github.com/jeremyhahn/go-luks2/internal/volkey"
)

// rotFixture is newReencFixture with Reencrypt's hot zone capped to the
// fixture's zone, so a run has several zones.
func rotFixture(t *testing.T, sectorSize int) *reencFixture {
	t.Helper()
	f := newReencFixture(t, sectorSize)
	rotCapZone(t, f.zone)
	return f
}

func rotCapZone(t *testing.T, zone uint64) {
	t.Helper()
	prev := reencryptTestMaxHotzone
	reencryptTestMaxHotzone = zone
	t.Cleanup(func() { reencryptTestMaxHotzone = prev })
}

// rotFixtureCipher formats a fixture with the given data cipher.
func rotFixtureCipher(t *testing.T, cipher, mode string, keyBits int) *reencFixture {
	t.Helper()
	f := &reencFixture{path: filepath.Join(t.TempDir(), "volume.img"), sectorSize: 512, zone: 1024}
	dataLen := int(f.zone)*reencTestZones + f.sectorSize
	img, err := os.Create(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := img.Truncate(16<<20 + int64(dataLen)); err != nil {
		t.Fatal(err)
	}
	if err := img.Close(); err != nil {
		t.Fatal(err)
	}
	opts := standardFormatOptions(f.path)
	opts.Cipher, opts.CipherMode, opts.KeySize = cipher, mode, keyBits
	if err := formatWithSys(opts, reencTestSys()); err != nil {
		t.Fatalf("format: %v", err)
	}
	f.oldKey = reencKeyFor(t, f.path, conformancePassphrase)
	f.plain = make([]byte, dataLen)
	if _, err := rand.Read(f.plain); err != nil {
		t.Fatal(err)
	}
	f.writeData(t, "0", f.oldKey, f.plain)
	rotCapZone(t, f.zone)
	return f
}

func rotOpen(t *testing.T, path string, sys volumeSys) *Volume {
	t.Helper()
	v, err := Open(context.Background(), path, withTestSys(sys))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = v.Close() })
	return v
}

func rotUnlock(t *testing.T, v *Volume) *Key {
	t.Helper()
	key, err := v.Unlock(context.Background(), txnPassphrase(t, conformancePassphrase))
	if err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	t.Cleanup(key.Destroy)
	return key
}

func rotKeyBytes(t *testing.T, k *Key) []byte {
	t.Helper()
	var out []byte
	if err := volkey.Borrow("test", k, func(b []byte) error { out = bytes.Clone(b); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func rotSlot0(t *testing.T) []ReencryptKeyslot {
	return []ReencryptKeyslot{{Slot: 0, Pass: txnPassphrase(t, conformancePassphrase)}}
}

// rotCheck asserts a finished rotation: one segment and digest, the data
// under the new key, and every passphrase opening the new key.
func rotCheck(t *testing.T, f *reencFixture, newKey []byte, passes ...string) *header.Metadata {
	t.Helper()
	_, m, err := readHeaderForTest(f.path)
	if err != nil {
		t.Fatalf("final header: %v", err)
	}
	if _, in, err := m.ReencryptState(); err != nil || in {
		t.Fatalf("final header still in reencryption (%v)", err)
	}
	if len(m.Segments) != 1 || m.Segments["0"] == nil || len(m.Digests) != 1 || m.Config.Requirements != nil {
		t.Fatalf("final header: %d segments, %d digests, requirements %v", len(m.Segments), len(m.Digests), m.Config.Requirements)
	}
	if got := f.readPlain(t, "0", newKey); !bytes.Equal(got, f.plain) {
		t.Fatal("the data does not decrypt to the plaintext under the new key")
	}
	if len(m.Keyslots) != len(passes) {
		t.Fatalf("%d keyslots remain, want %d", len(m.Keyslots), len(passes))
	}
	for _, p := range passes {
		if got := reencKeyFor(t, f.path, p); !bytes.Equal(got, newKey) {
			t.Fatalf("passphrase %q does not open the new volume key", p)
		}
	}
	return m
}

func TestReencryptAPI(t *testing.T) {
	for _, sector := range []int{512, 4096} {
		t.Run(fmt.Sprintf("sector%d", sector), func(t *testing.T) {
			f := rotFixture(t, sector)
			v := rotOpen(t, f.path, reencTestSys())
			var prog []ReencryptProgress
			nk, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{
				Keyslots: rotSlot0(t),
				Progress: func(p ReencryptProgress) { prog = append(prog, p) },
			})
			if err != nil {
				t.Fatalf("Reencrypt: %v", err)
			}
			defer nk.Destroy()
			rotCheck(t, f, rotKeyBytes(t, nk), conformancePassphrase)
			if len(prog) < 2 {
				t.Fatalf("%d progress reports, want one per zone", len(prog))
			}
			for i, p := range prog {
				if p.Total != uint64(len(f.plain)) || (i > 0 && p.Done <= prog[i-1].Done) {
					t.Fatalf("progress %d: %+v after %+v", i, p, prog[max(i-1, 0)])
				}
			}
			if last := prog[len(prog)-1]; last.Done != last.Total {
				t.Fatalf("progress ends at %d of %d", last.Done, last.Total)
			}
		})
	}
}

func TestReencryptRebindsEveryKeyslot(t *testing.T) {
	f := rotFixture(t, 512)
	ctx := context.Background()
	v := rotOpen(t, f.path, reencTestSys())
	key := rotUnlock(t, v)
	for _, p := range []string{"rotation pass one", "rotation pass two"} {
		if _, err := v.AddKeyslot(ctx, key, txnPassphrase(t, p), KeyslotParams{}); err != nil {
			t.Fatalf("AddKeyslot: %v", err)
		}
	}
	hdr, m, err := readHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	m.Tokens["0"] = &header.Token{Type: "rotation-test", Keyslots: []string{"2"}}
	if err := writeHeaderForTest(f.path, hdr, m); err != nil {
		t.Fatal(err)
	}
	all := func() []ReencryptKeyslot {
		return []ReencryptKeyslot{
			{Slot: 0, Pass: txnPassphrase(t, conformancePassphrase)},
			{Slot: 1, Pass: txnPassphrase(t, "rotation pass one")},
			{Slot: 2, Pass: txnPassphrase(t, "rotation pass two")},
		}
	}
	before := f.raw(t, 0, 16<<20+len(f.plain))
	for name, slots := range map[string][]ReencryptKeyslot{
		"missing slot":     all()[:2],
		"wrong credential": {all()[0], {Slot: 1, Pass: txnPassphrase(t, "not it")}, all()[2]},
		"named twice":      append(all(), all()[1]),
		"no such slot":     append(all(), ReencryptKeyslot{Slot: 7, Pass: txnPassphrase(t, "x")}),
		"none":             nil,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Reencrypt(ctx, key, ReencryptParams{Keyslots: slots}); err == nil {
				t.Fatal("Reencrypt accepted an incomplete keyslot list")
			}
			if !bytes.Equal(f.raw(t, 0, 16<<20+len(f.plain)), before) {
				t.Fatal("a refused rotation wrote the image")
			}
		})
	}

	nk, err := v.Reencrypt(ctx, key, ReencryptParams{Keyslots: all()})
	if err != nil {
		t.Fatalf("Reencrypt: %v", err)
	}
	defer nk.Destroy()
	m = rotCheck(t, f, rotKeyBytes(t, nk), conformancePassphrase, "rotation pass one", "rotation pass two")
	tok := m.Tokens["0"]
	if tok == nil || len(tok.Keyslots) != 1 {
		t.Fatalf("token after rotation: %+v", tok)
	}
	if ks := m.Keyslots[tok.Keyslots[0]]; ks == nil {
		t.Fatalf("the token names keyslot %s, which is gone", tok.Keyslots[0])
	}
	if got := reencKeyForSlot(t, f, tok.Keyslots[0], "rotation pass two"); !bytes.Equal(got, rotKeyBytes(t, nk)) {
		t.Fatal("the token's keyslot is not the rebound twin of its old keyslot")
	}
}

// reencKeyForSlot opens one keyslot with a passphrase.
func reencKeyForSlot(t *testing.T, f *reencFixture, id, pass string) []byte {
	t.Helper()
	_, m, err := readHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	img, err := os.Open(f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = img.Close() }()
	k, err := unlockKeyslotFrom(context.Background(), img, id, []byte(pass), m.Keyslots[id], m.Digests, m.Segments, reencTestSys())
	if err != nil {
		t.Fatalf("keyslot %s: %v", id, err)
	}
	defer custody.Release(k)
	var out []byte
	if err := secret.Borrow("test", k, func(b []byte) error { out = bytes.Clone(b); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReencryptCipherChange(t *testing.T) {
	cases := []struct {
		name         string
		cipher, mode string
		bits         int
		p            ReencryptParams
		wantCipher   string
		wantBits     int
	}{
		{"xts512 to xts256", "aes", "xts-plain64", 512, ReencryptParams{KeySize: 256}, "aes-xts-plain64", 256},
		{"cbc-essiv to xts", "aes", "cbc-essiv:sha256", 256, ReencryptParams{Cipher: "aes-xts-plain64", KeySize: 512}, "aes-xts-plain64", 512},
		{"xts to cbc-essiv", "aes", "xts-plain64", 512, ReencryptParams{Cipher: "aes-cbc-essiv:sha256"}, "aes-cbc-essiv:sha256", 256},
		{"same cipher journal", "aes", "xts-plain64", 256, ReencryptParams{Resilience: ReencryptResilienceJournal}, "aes-xts-plain64", 256},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := rotFixtureCipher(t, tc.cipher, tc.mode, tc.bits)
			v := rotOpen(t, f.path, reencTestSys())
			p := tc.p
			p.Keyslots = rotSlot0(t)
			if v.sys.fipsMode() && tc.wantCipher != "aes-xts-plain64" {
				// Under the FIPS gate a non-approved target is refused,
				// never replaced.
				_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), p)
				if !errors.Is(err, ErrUnsupported) || !errors.Is(err, ErrFIPSNotApproved) {
					t.Fatalf("Reencrypt to %s in FIPS mode: %v, want ErrUnsupported and ErrFIPSNotApproved", tc.wantCipher, err)
				}
				return
			}
			nk, err := v.Reencrypt(context.Background(), rotUnlock(t, v), p)
			if err != nil {
				t.Fatalf("Reencrypt: %v", err)
			}
			defer nk.Destroy()
			newKey := rotKeyBytes(t, nk)
			if len(newKey)*8 != tc.wantBits {
				t.Fatalf("new key is %d bits, want %d", len(newKey)*8, tc.wantBits)
			}
			m := rotCheck(t, f, newKey, conformancePassphrase)
			if got := m.Segments["0"].Encryption; got != tc.wantCipher {
				t.Fatalf("segment cipher %q, want %q", got, tc.wantCipher)
			}
		})
	}

	f := rotFixture(t, 512)
	before := f.raw(t, 0, 16<<20+len(f.plain))
	for name, tc := range map[string]struct {
		p    ReencryptParams
		fips bool
	}{
		"serpent":          {ReencryptParams{Cipher: "serpent-xts-plain64"}, false},
		"xts 384":          {ReencryptParams{KeySize: 384}, false},
		"cbc 512":          {ReencryptParams{Cipher: "aes-cbc-essiv:sha256", KeySize: 512}, false},
		"cbc in FIPS mode": {ReencryptParams{Cipher: "aes-cbc-essiv:sha256"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			v := rotOpen(t, f.path, reencTestSys())
			key := rotUnlock(t, v)
			v.sys.fipsMode = func() fips.Mode { return fips.Mode(tc.fips) }
			p := tc.p
			p.Keyslots = rotSlot0(t)
			_, err := v.Reencrypt(context.Background(), key, p)
			if !errors.Is(err, ErrUnsupported) {
				t.Fatalf("Reencrypt: %v, want ErrUnsupported", err)
			}
			if tc.fips && !errors.Is(err, ErrFIPSNotApproved) {
				t.Fatalf("Reencrypt in FIPS mode: %v, want ErrFIPSNotApproved", err)
			}
			if !bytes.Equal(f.raw(t, 0, 16<<20+len(f.plain)), before) {
				t.Fatal("a refused rotation wrote the image")
			}
		})
	}
}

// TestReencryptRefusesANonApprovedCipherInFIPSMode checks the refusal of a
// data cipher FIPS mode does not approve, named by the caller or kept from the
// volume: it matches both errors, names the cipher and writes nothing.
func TestReencryptRefusesANonApprovedCipherInFIPSMode(t *testing.T) {
	const cbc = "aes-cbc-essiv:sha256"
	for _, tc := range []struct {
		name   string
		mode   string
		bits   int
		params ReencryptParams
	}{
		{"named by the caller", "xts-plain64", 512, ReencryptParams{Cipher: cbc}},
		{"kept from the volume", "cbc-essiv:sha256", 256, ReencryptParams{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := rotFixtureCipher(t, "aes", tc.mode, tc.bits)
			before := f.raw(t, 0, 16<<20+len(f.plain))
			v := rotOpen(t, f.path, reencTestSys())
			key := rotUnlock(t, v)
			v.sys.fipsMode = func() fips.Mode { return true }
			p := tc.params
			p.Keyslots = rotSlot0(t)

			_, err := v.Reencrypt(context.Background(), key, p)
			for _, want := range []error{ErrUnsupported, ErrFIPSNotApproved} {
				if !errors.Is(err, want) {
					t.Errorf("Reencrypt: %v, want a match for %v", err, want)
				}
			}
			if err != nil && !strings.Contains(err.Error(), cbc) {
				t.Errorf("Reencrypt: %v, want the cipher %s named", err, cbc)
			}
			if !bytes.Equal(f.raw(t, 0, 16<<20+len(f.plain)), before) {
				t.Error("a refused rotation wrote the image")
			}
		})
	}
}

// TestReencryptReadsTheMedium models the interop failure where cryptsetup
// mapped a rotated volume to different plaintext: the plaintext was written
// through a dm-crypt mapping, which writes past the device's page cache, so
// pages cached before that write still held the earlier ciphertext. A run
// that read through the cache re-encrypted the stale data. The rotation must
// sync and evict before it reads, so what it rewrites is what is on the
// medium.
func TestReencryptReadsTheMedium(t *testing.T) {
	for _, resume := range []bool{false, true} {
		t.Run(fmt.Sprintf("resume=%v", resume), func(t *testing.T) {
			f := rotFixtureCipher(t, "aes", "xts-plain64", 512)
			const dataOffset = 16 << 20
			stale := f.raw(t, 0, dataOffset+len(f.plain))
			// The mapping's write: new plaintext reaches the medium, not the cache.
			fresh := make([]byte, len(f.plain))
			if _, err := rand.Read(fresh); err != nil {
				t.Fatal(err)
			}
			f.writeData(t, "0", f.oldKey, fresh)
			f.plain = fresh

			sys := reencTestSys()
			dropped, synced := false, false
			sys.syncDevice = func(*os.File) error { synced = true; return nil }
			sys.dropDeviceCache = func(*os.File) error { dropped = synced; return nil }
			sys.pinnedDeviceReader = func(file *os.File) io.ReaderAt {
				return readerFunc(func(p []byte, off int64) (int, error) {
					if dropped || off < dataOffset || off+int64(len(p)) > int64(len(stale)) {
						return file.ReadAt(p, off)
					}
					return copy(p, stale[off:]), nil
				})
			}
			v := rotOpen(t, f.path, sys)
			key := rotUnlock(t, v)
			if resume {
				// A run canceled after its first zone leaves the rest for
				// ResumeReencrypt, whose own reads must come off the medium.
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				_, err := v.Reencrypt(ctx, key, ReencryptParams{Keyslots: rotSlot0(t), Progress: func(ReencryptProgress) { cancel() }})
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("Reencrypt canceled after one zone: %v, want context.Canceled", err)
				}
				dropped, synced = false, false
				nk, err := v.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{})
				if err != nil {
					t.Fatalf("ResumeReencrypt: %v", err)
				}
				defer nk.Destroy()
				rotCheck(t, f, rotKeyBytes(t, nk), conformancePassphrase)
				return
			}
			nk, err := v.Reencrypt(context.Background(), key, ReencryptParams{Keyslots: rotSlot0(t)})
			if err != nil {
				t.Fatalf("Reencrypt: %v", err)
			}
			defer nk.Destroy()
			rotCheck(t, f, rotKeyBytes(t, nk), conformancePassphrase)
		})
	}
}

func TestReencryptResilienceCrashResume(t *testing.T) {
	ops := map[string][]string{
		ReencryptResilienceJournal: {"store the hot zone journal", "write the hot zone header", "write the hot zone data", "write the post-zone header"},
		// none protects nothing: a crash after the zone's data write and
		// before its post-zone header loses that zone, as in cryptsetup, so
		// only a crash before the data write is resumable.
		ReencryptResilienceNone: {"write the hot zone data"},
	}
	// The cap is package-wide, so it is set once, outside the parallel runs.
	rotCapZone(t, 2*512)
	for res, list := range ops {
		for _, zone := range []struct {
			name string
			n    int
		}{{"first", 0}, {"middle", reencTestZones / 2}, {"last", reencTestZones}} {
			for _, op := range list {
				t.Run(res+"/"+zone.name+"/"+op, func(t *testing.T) {
					t.Parallel()
					f := newReencFixture(t, 512)
					v := rotOpen(t, f.path, crashSys(op, zone.n))
					_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Resilience: res, Keyslots: rotSlot0(t)})
					if !errors.Is(err, errReencTestCrash) {
						t.Fatalf("Reencrypt: %v, want the injected crash", err)
					}
					v2 := rotOpen(t, f.path, reencTestSys())
					nk, err := v2.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{})
					if err != nil {
						t.Fatalf("ResumeReencrypt: %v", err)
					}
					defer nk.Destroy()
					rotCheck(t, f, rotKeyBytes(t, nk), conformancePassphrase)
				})
			}
		}
	}
}

func TestResumeReencryptCanceled(t *testing.T) {
	f := rotFixture(t, 512)
	v := rotOpen(t, f.path, reencTestSys())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := v.Reencrypt(ctx, rotUnlock(t, v), ReencryptParams{
		Keyslots: rotSlot0(t),
		Progress: func(p ReencryptProgress) {
			if p.Done >= 2*f.zone {
				cancel()
			}
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Reencrypt: %v, want context.Canceled", err)
	}
	if _, err := v.Unlock(context.Background(), txnPassphrase(t, conformancePassphrase)); err == nil {
		t.Fatal("Unlock opened a volume mid-rotation")
	}
	if _, err := v.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{Cipher: "aes-xts-plain64"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ResumeReencrypt with a cipher: %v, want ErrInvalidArgument", err)
	}
	if _, err := v.ResumeReencrypt(context.Background(), txnPassphrase(t, "not it"), ReencryptParams{}); err == nil {
		t.Fatal("ResumeReencrypt accepted a wrong passphrase")
	}
	var prog []ReencryptProgress
	nk, err := v.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{
		Progress: func(p ReencryptProgress) { prog = append(prog, p) },
	})
	if err != nil {
		t.Fatalf("ResumeReencrypt: %v", err)
	}
	defer nk.Destroy()
	rotCheck(t, f, rotKeyBytes(t, nk), conformancePassphrase)
	if len(prog) == 0 || prog[0].Done <= 2*f.zone || prog[len(prog)-1].Done != prog[len(prog)-1].Total {
		t.Fatalf("resumed progress %+v", prog)
	}
	if _, err := v.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ResumeReencrypt of a finished volume: %v, want ErrInvalidArgument", err)
	}
}

// TestResumeReencryptRefusesANonApprovedDestinationInFIPSMode resumes, in a
// FIPS process, a rotation to aes-cbc-essiv:sha256 started outside FIPS
// mode: the recorded destination is refused before any repair, recovery or
// write, as a fresh rotation to it is.
func TestResumeReencryptRefusesANonApprovedDestinationInFIPSMode(t *testing.T) {
	f := rotFixtureCipher(t, "aes", "xts-plain64", 512)
	sys := crashSys("write the post-zone header", 1)
	sys.fipsMode = func() fips.Mode { return fips.Mode(false) }
	v := rotOpen(t, f.path, sys)
	_, err := v.Reencrypt(context.Background(), rotUnlock(t, v), ReencryptParams{Cipher: "aes-cbc-essiv:sha256", Keyslots: rotSlot0(t)})
	if !errors.Is(err, errReencTestCrash) {
		t.Fatalf("Reencrypt: %v, want the injected crash", err)
	}
	before := readFileBytes(t, f.path)
	fipsSys := reencTestSys()
	fipsSys.fipsMode = func() fips.Mode { return fips.Mode(true) }
	v2 := rotOpen(t, f.path, fipsSys)
	if _, err := v2.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{}); !errors.Is(err, ErrUnsupported) || !errors.Is(err, ErrFIPSNotApproved) {
		t.Fatalf("ResumeReencrypt to aes-cbc-essiv:sha256 in FIPS mode: %v, want ErrUnsupported and ErrFIPSNotApproved", err)
	}
	if !bytes.Equal(readFileBytes(t, f.path), before) {
		t.Fatal("a refused FIPS resume changed the volume")
	}
}

func TestReencryptStillRefused(t *testing.T) {
	f := rotFixture(t, 512)
	ctx := context.Background()
	v := rotOpen(t, f.path, reencTestSys())
	key := rotUnlock(t, v)
	before := f.raw(t, 0, 16<<20+len(f.plain))
	for name, tc := range map[string]struct {
		p    ReencryptParams
		want error
	}{
		"datashift":          {ReencryptParams{Resilience: header.ReencryptResilienceDatashift}, ErrUnsupported},
		"datashift-checksum": {ReencryptParams{Resilience: header.ReencryptResilienceDatashiftChecksum}, ErrUnsupported},
		"datashift-journal":  {ReencryptParams{Resilience: header.ReencryptResilienceDatashiftJournal}, ErrUnsupported},
		"unknown resilience": {ReencryptParams{Resilience: "mirror"}, ErrInvalidArgument},
	} {
		t.Run(name, func(t *testing.T) {
			p := tc.p
			p.Keyslots = rotSlot0(t)
			if _, err := v.Reencrypt(ctx, key, p); !errors.Is(err, tc.want) {
				t.Fatalf("Reencrypt: %v, want %v", err, tc.want)
			}
			if !bytes.Equal(f.raw(t, 0, 16<<20+len(f.plain)), before) {
				t.Fatal("a refused rotation wrote the image")
			}
		})
	}
	if _, err := v.Reencrypt(ctx, nil, ReencryptParams{Keyslots: rotSlot0(t)}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil key: %v", err)
	}
	// Backward, encrypt and decrypt runs (adding or removing encryption is
	// not a key rotation) are refused on resume of a header that names them;
	// the public parameters cannot ask for them, nor for an integrity change.
	base := header.ReencryptKeyslot{Mode: header.ReencryptModeReencrypt, Direction: header.ReencryptDirectionForward, Resilience: header.ReencryptResilienceJournal}
	for name, mutate := range map[string]func(*header.ReencryptKeyslot){
		"backward": func(k *header.ReencryptKeyslot) { k.Direction = header.ReencryptDirectionBackward },
		"encrypt":  func(k *header.ReencryptKeyslot) { k.Mode = header.ReencryptModeEncrypt },
		"decrypt":  func(k *header.ReencryptKeyslot) { k.Mode = header.ReencryptModeDecrypt },
	} {
		k := base
		mutate(&k)
		if err := checkReencryptSupported(k, "aes-xts-plain64"); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("%s: %v, want ErrUnsupported", name, err)
		}
	}

	// A volume already mid-rotation is refused by Reencrypt.
	cctx, cancel := context.WithCancel(ctx)
	_, err := v.Reencrypt(cctx, key, ReencryptParams{Keyslots: rotSlot0(t), Progress: func(ReencryptProgress) { cancel() }})
	cancel()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Reencrypt: %v, want context.Canceled", err)
	}
	if _, err := v.Reencrypt(ctx, key, ReencryptParams{Keyslots: rotSlot0(t)}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Reencrypt of a volume mid-rotation: %v, want ErrInvalidArgument", err)
	}
}

// TestReencryptParamsExportsExactFields holds ReencryptParams to its exact
// exported fields, so an option joins the public API only on purpose: Mapping
// is the one way to name an active mapping. WithTarget, which hands the driver
// its target, stays out of Volume's exported methods.
func TestReencryptParamsExportsExactFields(t *testing.T) {
	want := []string{"Cipher", "KeySize", "Resilience", "Keyslots", "Progress", "Mapping"}
	var got []string
	for _, f := range reflect.VisibleFields(reflect.TypeFor[ReencryptParams]()) {
		if f.IsExported() {
			got = append(got, f.Name)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("ReencryptParams exports %v, want %v", got, want)
	}
	if _, ok := reflect.TypeFor[*Volume]().MethodByName("WithTarget"); ok {
		t.Error("Volume exports WithTarget, which only pkg/dmcrypt needs")
	}
}

// TestReencryptRefusesAnOpenVolume: a mapped volume is refused in this
// release, by both entry points, before anything is written.
func TestReencryptRefusesAnOpenVolume(t *testing.T) {
	f := rotFixture(t, 512)
	before := f.raw(t, 0, 16<<20+len(f.plain))
	v := rotOpen(t, f.path, reencTestSys())
	key := rotUnlock(t, v)
	real := v.sys.openFile
	v.sys.openFile = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		// Stands in for the kernel's EBUSY on the exclusive claim of an
		// active mapping (device.Locked.Claim reopens /proc/self/fd).
		if strings.HasPrefix(name, "/proc/self/fd/") && flag&os.O_EXCL != 0 {
			return nil, &fs.PathError{Op: "open", Path: name, Err: syscall.EBUSY}
		}
		return real(name, flag, perm)
	}
	if _, err := v.Reencrypt(context.Background(), key, ReencryptParams{Keyslots: rotSlot0(t)}); !errors.Is(err, ErrDeviceInUse) {
		t.Fatalf("Reencrypt of an open volume: %v, want ErrDeviceInUse", err)
	}
	if _, err := v.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{}); !errors.Is(err, ErrDeviceInUse) {
		t.Fatalf("ResumeReencrypt of an open volume: %v, want ErrDeviceInUse", err)
	}
	if !bytes.Equal(f.raw(t, 0, 16<<20+len(f.plain)), before) {
		t.Fatal("a refused rotation wrote the image")
	}
}
