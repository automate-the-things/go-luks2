// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build !integration

package luks2

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/internal/secret"
)

// The reencryption data path on file images: no root, no device.

const (
	reencTestNewPass = "new passphrase for the rotation"
	reencTestZones   = 5 // whole zones; a short last zone follows
)

var errReencTestCrash = errors.New("simulated crash")

// reencFixture is a formatted image with known plaintext under the old key.
type reencFixture struct {
	path        string
	sectorSize  int
	sectorBytes uint32
	zone        uint64
	plain       []byte
	oldKey      []byte
	newKey      []byte
}

// reencTestSys is testVolumeSys with a cheap stand-in for the keyslot KDF,
// so a case pays no Argon2 pass for the new passphrase keyslot. The image is
// formatted with it too, so every keyslot uses the same stand-in.
func reencTestSys() volumeSys {
	sys := testVolumeSys()
	sys.passphraseKDFOverride = func(_ context.Context, p []byte, kdf *header.KDF, size int) (enclave.ByteAccess, error) {
		out := make([]byte, 0, size+sha512.Size)
		for i := byte(0); len(out) < size; i++ {
			h := sha512.New()
			h.Write([]byte{i})
			h.Write([]byte(kdf.Salt))
			h.Write(p)
			out = h.Sum(out)
		}
		return enclave.NewMemoryCopy(out[:size])
	}
	// A 4Kn test device: checksum runs over every sector size the tests
	// format. Tests of a device that writes less atomically set their own.
	sys.atomicWriteUnit = func(*os.File) (uint64, error) { return 4096, nil }
	return sys
}

// reencKeyFor opens the volume key with passphrase under reencTestSys.
func reencKeyFor(t *testing.T, path, passphrase string) []byte {
	t.Helper()

	_, m, err := readHeaderForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	mk, err := getMasterKey(path, []byte(passphrase), m, reencTestSys())
	if err != nil {
		t.Fatalf("open with passphrase: %v", err)
	}
	defer mustDestroy(t, mk)
	var out []byte
	if err := secret.Borrow("test copy", mk, func(b []byte) error {
		out = bytes.Clone(b)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// reencTestPos is the file offset of the device position pos.
func reencTestPos(t *testing.T, pos uint64) int64 {
	t.Helper()

	off, err := reencryptFileOffset(pos)
	if err != nil {
		t.Fatal(err)
	}
	return off
}

func newReencFixture(t *testing.T, sectorSize int) *reencFixture {
	t.Helper()

	if sectorSize <= 0 || sectorSize > 4096 {
		t.Fatalf("sector size %d", sectorSize)
	}
	zone := 2 * uint64(sectorSize)
	return newReencFixtureSized(t, sectorSize, uint32(sectorSize), zone, int(zone)*reencTestZones+sectorSize)
}

// newReencFixtureSized formats a fixture of dataLen data bytes whose
// checksum block is block bytes and whose hot zone is zone bytes.
func newReencFixtureSized(t *testing.T, sectorSize int, block uint32, zone uint64, dataLen int) *reencFixture {
	t.Helper()

	f := &reencFixture{
		path:        filepath.Join(t.TempDir(), "volume.img"),
		sectorSize:  sectorSize,
		sectorBytes: block,
		zone:        zone,
	}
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
	opts.SectorSize = sectorSize
	if err := formatWithSys(opts, reencTestSys()); err != nil {
		t.Fatalf("format: %v", err)
	}
	f.oldKey = reencKeyFor(t, f.path, conformancePassphrase)
	f.newKey = make([]byte, len(f.oldKey))
	if _, err := rand.Read(f.newKey); err != nil {
		t.Fatal(err)
	}
	f.plain = make([]byte, dataLen)
	if _, err := rand.Read(f.plain); err != nil {
		t.Fatal(err)
	}
	f.writeData(t, "0", f.oldKey, f.plain)
	return f
}

// side reads the geometry of segment id from the image header.
func (f *reencFixture) side(t *testing.T, id string) reencryptSide {
	t.Helper()

	_, m, err := readHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := reencryptSideOf(m, id, reencTestSys())
	if err != nil {
		t.Fatalf("segment %s: %v", id, err)
	}
	return s
}

func (f *reencFixture) writeData(t *testing.T, id string, key, plain []byte) {
	t.Helper()

	s := f.side(t, id)
	buf := bytes.Clone(plain)
	if err := s.crypt(enclaveFrom(t, key), buf, 0, false); err != nil {
		t.Fatal(err)
	}
	img, err := os.OpenFile(f.path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = img.Close() }()
	if _, err := img.WriteAt(buf, reencTestPos(t, s.offset)); err != nil {
		t.Fatal(err)
	}
}

func (f *reencFixture) readPlain(t *testing.T, id string, key []byte) []byte {
	t.Helper()

	s := f.side(t, id)
	buf := f.raw(t, reencTestPos(t, s.offset), len(f.plain))
	if err := s.crypt(enclaveFrom(t, key), buf, 0, true); err != nil {
		t.Fatal(err)
	}
	return buf
}

func (f *reencFixture) raw(t *testing.T, offset int64, n int) []byte {
	t.Helper()

	img, err := os.Open(f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = img.Close() }()
	buf := make([]byte, n)
	if _, err := img.ReadAt(buf, offset); err != nil {
		t.Fatal(err)
	}
	return buf
}

func (f *reencFixture) params() header.ReencryptInitParams {
	return header.ReencryptInitParams{
		Keyslot: header.ReencryptKeyslot{
			Mode:       header.ReencryptModeReencrypt,
			Direction:  header.ReencryptDirectionForward,
			Resilience: header.ReencryptResilienceChecksum,
			Hash:       "sha256",
			SectorSize: f.sectorBytes,
		},
		Encryption: reencryptDataCipher,
		SectorSize: f.sectorSize,
		Version:    2,
	}
}

// withDevice runs fn under the device lock with sys.
func (f *reencFixture) withDevice(t *testing.T, sys volumeSys, fn func(*keyslotDevice) error) error {
	t.Helper()

	lock, dev, err := lockKeyslotDevice(context.Background(), f.path, sys)
	if err != nil {
		t.Fatalf("lock %s: %v", f.path, err)
	}
	defer func() { _ = lock.Release() }()
	return fn(dev)
}

func (f *reencFixture) start(t *testing.T, sys volumeSys, oldKey, newKey []byte, p header.ReencryptInitParams) error {
	t.Helper()

	return f.withDevice(t, sys, func(dev *keyslotDevice) error {
		return reencryptStart(context.Background(), dev, enclaveFrom(t, oldKey), enclaveFrom(t, newKey), []reencryptRebind{{slot: "0", pass: []byte(reencTestNewPass)}}, p)
	})
}

func (f *reencFixture) run(t *testing.T, ctx context.Context, sys volumeSys, oldKey, newKey []byte) error {
	t.Helper()

	return f.withDevice(t, sys, func(dev *keyslotDevice) error {
		return reencryptRun(ctx, dev, enclaveFrom(t, oldKey), enclaveFrom(t, newKey), reencryptRunOptions{maxHotzone: f.zone})
	})
}

// TestReencryptRefusesDataShorterThanASector: a data area that holds no whole
// encryption sector is refused before a keyslot or a header copy changes, and
// a header already in such a run is refused as it is.
func TestReencryptRefusesDataShorterThanASector(t *testing.T) {
	for _, rest := range []int64{0, 512, 3584} {
		t.Run(strconv.FormatInt(rest, 10), func(t *testing.T) {
			f := newReencFixture(t, 4096)
			size := reencTestPos(t, f.side(t, "0").offset) + rest
			if err := os.Truncate(f.path, size); err != nil {
				t.Fatal(err)
			}
			pristine := f.raw(t, 0, int(size))
			if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); !errors.Is(err, ErrInvalidHeader) {
				t.Errorf("start: %v, want ErrInvalidHeader", err)
			}
			if !bytes.Equal(f.raw(t, 0, int(size)), pristine) {
				t.Error("a refused start wrote the image")
			}
		})
	}
	t.Run("resume", func(t *testing.T) {
		f := newReencFixture(t, 4096)
		if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
			t.Fatal(err)
		}
		size := reencTestPos(t, f.side(t, "0").offset) + 512
		if err := os.Truncate(f.path, size); err != nil {
			t.Fatal(err)
		}
		before := f.raw(t, 0, int(size))
		if err := f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey); !errors.Is(err, ErrInvalidHeader) {
			t.Errorf("run: %v, want ErrInvalidHeader", err)
		}
		if !bytes.Equal(f.raw(t, 0, int(size)), before) {
			t.Error("a refused run wrote the image")
		}
	})
}

// checkDone checks the final header and the data under the new key.
func (f *reencFixture) checkDone(t *testing.T) {
	t.Helper()

	_, m, err := readHeaderForTest(f.path)
	if err != nil {
		t.Fatalf("final header: %v", err)
	}
	if _, in, err := m.ReencryptState(); err != nil || in {
		t.Fatalf("final header still in reencryption (%v)", err)
	}
	if len(m.Segments) != 1 || m.Segments["0"] == nil || m.Config.Requirements != nil {
		t.Fatalf("final header: segments %v, requirements %v", m.Segments, m.Config.Requirements)
	}
	if len(m.Digests) != 1 {
		t.Fatalf("final header carries %d digests, want 1", len(m.Digests))
	}
	if got := f.readPlain(t, "0", f.newKey); !bytes.Equal(got, f.plain) {
		t.Fatal("the data does not decrypt to the plaintext under the new key")
	}
	if got := reencKeyFor(t, f.path, reencTestNewPass); !bytes.Equal(got, f.newKey) {
		t.Fatal("the new passphrase does not open the new volume key")
	}
	if _, err := getMasterKey(f.path, []byte(conformancePassphrase), m, reencTestSys()); err == nil {
		t.Fatal("the old passphrase still opens the volume")
	}
}

func reencSectorSizes(t *testing.T, fn func(t *testing.T, sectorSize int)) {
	for _, ss := range []int{512, 4096} {
		t.Run(fmt.Sprintf("sector%d", ss), func(t *testing.T) { fn(t, ss) })
	}
}

// TestReencryptFirstIVCounts512ByteUnits pins the IV of a rotation's data to
// dm-crypt's for a LUKS2 segment: 512-byte units from iv_tweak whatever the
// sector size, since LUKS2 never sets iv_large_sectors. Counting 4096-byte
// sectors wrote data cryptsetup then mapped to other plaintext.
func TestReencryptFirstIVCounts512ByteUnits(t *testing.T) {
	for _, s := range []reencryptSide{
		{ivTweak: 16, sectorSize: 512, sectorBytes: 512},
		{ivTweak: 16, sectorSize: 4096, sectorBytes: 4096},
	} {
		if got, want := s.firstIV(3*4096), uint64(16+24); got != want {
			t.Fatalf("sector size %d: firstIV(12288) = %d, want %d", s.sectorSize, got, want)
		}
	}
}

func TestReencryptRunFileImage(t *testing.T) {
	reencSectorSizes(t, func(t *testing.T, ss int) {
		f := newReencFixture(t, ss)
		if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
			t.Fatalf("start: %v", err)
		}
		// The init header leaves the data under the old key.
		if got := f.readPlain(t, "0", f.oldKey); !bytes.Equal(got, f.plain) {
			t.Fatal("start changed the data")
		}
		if err := f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey); err != nil {
			t.Fatalf("run: %v", err)
		}
		f.checkDone(t)
	})
}

// crashSys fails the n-th (0-based) write step named op, as a power cut
// just before that write.
func crashSys(op string, n int) volumeSys {
	sys := reencTestSys()
	seen := 0
	sys.keyslotWriteStep = func(ctx context.Context, _ *keyslotDevice, got string) error {
		if got == op {
			if seen == n {
				return errReencTestCrash
			}
			seen++
		}
		return ctx.Err()
	}
	return sys
}

func TestReencryptCrashResume(t *testing.T) {
	ops := []string{
		"store the hot zone checksums",
		"write the hot zone header",
		"write the hot zone data",
		"write the post-zone header",
	}
	reencSectorSizes(t, func(t *testing.T, ss int) {
		zones := map[string]int{"first": 0, "middle": reencTestZones / 2, "last": reencTestZones}
		for name, zone := range zones {
			for _, op := range ops {
				t.Run(name+"/"+op, func(t *testing.T) {
					t.Parallel()
					f := newReencFixture(t, ss)
					if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
						t.Fatalf("start: %v", err)
					}
					if err := f.run(t, context.Background(), crashSys(op, zone), f.oldKey, f.newKey); !errors.Is(err, errReencTestCrash) {
						t.Fatalf("run: %v, want the simulated crash", err)
					}
					if err := f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey); err != nil {
						t.Fatalf("resume: %v", err)
					}
					f.checkDone(t)
				})
			}
		}
	})
}

// TestReencryptCrashTornZone resumes a hot zone whose data write reached
// only some blocks: the checksums tell the old blocks from the new.
func TestReencryptCrashTornZone(t *testing.T) {
	reencSectorSizes(t, func(t *testing.T, ss int) {
		f := newReencFixture(t, ss)
		if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
			t.Fatalf("start: %v", err)
		}
		old := f.side(t, "0")
		oldPos := reencTestPos(t, old.offset)
		before := f.raw(t, oldPos, len(f.plain))
		const zone = 2
		if err := f.run(t, context.Background(), crashSys("write the post-zone header", zone), f.oldKey, f.newKey); !errors.Is(err, errReencTestCrash) {
			t.Fatalf("run: %v, want the simulated crash", err)
		}
		// Put the old ciphertext back on the first block of the hot zone.
		at := int64(zone) * 2 * int64(ss)
		img, err := os.OpenFile(f.path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := img.WriteAt(before[at:at+int64(ss)], oldPos+at); err != nil {
			t.Fatal(err)
		}
		if err := img.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey); err != nil {
			t.Fatalf("resume: %v", err)
		}
		f.checkDone(t)
	})
}

// reencTestResizeHotzone sets the size of the in-reencryption segment and
// moves every segment after it by the same amount, so the header still reads.
func reencTestResizeHotzone(t *testing.T, path string, size uint64) {
	t.Helper()

	_, m, err := readHeaderForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	segs, ok := doc["segments"].(map[string]any)
	if !ok {
		t.Fatal("the header JSON has no segments object")
	}
	var hot map[string]any
	for _, s := range segs {
		seg, _ := s.(map[string]any)
		flags, _ := seg["flags"].([]any)
		for _, fl := range flags {
			if fl == "in-reencryption" {
				hot = seg
			}
		}
	}
	if hot == nil {
		t.Fatal("the header has no in-reencryption segment")
	}
	num := func(v any) uint64 {
		s, _ := v.(string)
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatalf("segment number %v: %v", v, err)
		}
		return n
	}
	hotOffset, oldSize := num(hot["offset"]), num(hot["size"])
	delta := size - oldSize
	for _, s := range segs {
		seg, _ := s.(map[string]any)
		if off := num(seg["offset"]); off > hotOffset {
			seg["offset"] = strconv.FormatUint(off+delta, 10)
		}
	}
	hot["size"] = strconv.FormatUint(size, 10)
	if raw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	writeHeaderJSON(t, path, string(raw))
}

// TestReencryptResumeRefusesAnOversizedHotzone resumes a checksum image whose
// in-reencryption segment a tampered header has enlarged. The segment size is
// not covered by the verification digest, so the resume must refuse it before
// it reads or writes the zone, and leave the image as it was.
func TestReencryptResumeRefusesAnOversizedHotzone(t *testing.T) {
	sizes := map[string]uint64{
		"past the data area":      1 << 20,
		"over the hot zone limit": 2 * reencryptMaxHotzoneLength,
	}
	for name, size := range sizes {
		t.Run(name, func(t *testing.T) {
			f := newReencFixture(t, 512)
			if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
				t.Fatalf("start: %v", err)
			}
			if err := f.run(t, context.Background(), crashSys("write the hot zone data", 1), f.oldKey, f.newKey); !errors.Is(err, errReencTestCrash) {
				t.Fatalf("run: %v, want the simulated crash", err)
			}
			reencTestResizeHotzone(t, f.path, size)
			before, err := os.ReadFile(f.path)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey); !errors.Is(err, ErrInvalidHeader) {
				t.Fatalf("resume: %v, want ErrInvalidHeader", err)
			}
			after, err := os.ReadFile(f.path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("the refused resume changed the image")
			}
		})
	}
}

// TestReencryptRecoverZoneBoundsTheHotzone checks each bound recoverZone puts
// on a hot zone read from the header before it allocates, reads or writes.
func TestReencryptRecoverZoneBoundsTheHotzone(t *testing.T) {
	const block, hashSize, areaSize = 512, 32, 4096
	cases := []struct {
		name       string
		resilience string
		dataSize   uint64
		zone       header.ReencryptRange
	}{
		{"checksums past the keyslot area", header.ReencryptResilienceChecksum, 1 << 20,
			header.ReencryptRange{Offset: 0, Length: (areaSize/hashSize + 1) * block}},
		{"over the hot zone limit", header.ReencryptResilienceChecksum, 1 << 40,
			header.ReencryptRange{Offset: 0, Length: reencryptMaxHotzoneLength + block}},
		{"offset past the data area", header.ReencryptResilienceChecksum, 1 << 20,
			header.ReencryptRange{Offset: 1<<20 + block, Length: block}},
		{"end past the data area", header.ReencryptResilienceChecksum, 1 << 20,
			header.ReencryptRange{Offset: 1<<20 - block, Length: 2 * block}},
		{"journal end past the data area", header.ReencryptResilienceJournal, 1 << 20,
			header.ReencryptRange{Offset: 1<<20 - block, Length: 2 * block}},
		{"past the journal", header.ReencryptResilienceJournal, 1 << 20,
			header.ReencryptRange{Offset: 0, Length: areaSize + block}},
		{"not whole checksum blocks", header.ReencryptResilienceChecksum, 1 << 20,
			header.ReencryptRange{Offset: 0, Length: block + block/2}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// No device: a zone that passes the bounds would panic on r.dev.
			r := &reencryptRunner{block: block, hashSize: hashSize, areaSize: areaSize,
				dataSize: tc.dataSize, resilience: tc.resilience}
			if err := r.recoverZone(context.Background(), tc.zone, false); !errors.Is(err, ErrInvalidHeader) {
				t.Fatalf("recoverZone: %v, want ErrInvalidHeader", err)
			}
		})
	}
}

func TestReencryptCancelResume(t *testing.T) {
	reencSectorSizes(t, func(t *testing.T, ss int) {
		f := newReencFixture(t, ss)
		if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
			t.Fatalf("start: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sys := reencTestSys()
		posts := 0
		sys.keyslotWriteStep = func(_ context.Context, _ *keyslotDevice, op string) error {
			if op == "write the post-zone header" {
				if posts++; posts == 2 {
					cancel()
				}
			}
			return nil
		}
		if err := f.run(t, ctx, sys, f.oldKey, f.newKey); !errors.Is(err, context.Canceled) {
			t.Fatalf("run: %v, want context.Canceled", err)
		}
		_, m, err := readHeaderForTest(f.path)
		if err != nil {
			t.Fatal(err)
		}
		state, in, err := m.ReencryptState()
		if err != nil || !in {
			t.Fatalf("canceled run left no reencryption state (%v)", err)
		}
		prog, err := state.Progress(m)
		if err != nil {
			t.Fatal(err)
		}
		if prog.InHotzone || prog.Done.Length != 2*f.zone {
			t.Fatalf("canceled run: progress %+v, want two zones done", prog)
		}
		if err := f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey); err != nil {
			t.Fatalf("resume: %v", err)
		}
		f.checkDone(t)
	})
}

func TestReencryptRefusals(t *testing.T) {
	f := newReencFixture(t, 512)
	pristine := f.raw(t, 0, 16<<20)
	unchanged := func(t *testing.T) {
		t.Helper()
		if !bytes.Equal(f.raw(t, 0, 16<<20), pristine) {
			t.Fatal("a refused start wrote the header")
		}
	}
	wrongKey := make([]byte, len(f.oldKey))
	if _, err := rand.Read(wrongKey); err != nil {
		t.Fatal(err)
	}

	unsupported := map[string]func(*header.ReencryptInitParams){
		"datashift": func(p *header.ReencryptInitParams) { p.Keyslot.Resilience = header.ReencryptResilienceDatashift },
		"backward":  func(p *header.ReencryptInitParams) { p.Keyslot.Direction = header.ReencryptDirectionBackward },
		"encrypt":   func(p *header.ReencryptInitParams) { p.Keyslot.Mode = header.ReencryptModeEncrypt },
		"decrypt":   func(p *header.ReencryptInitParams) { p.Keyslot.Mode = header.ReencryptModeDecrypt },
		"serpent":   func(p *header.ReencryptInitParams) { p.Encryption = "serpent-xts-plain64" },
		"sha1":      func(p *header.ReencryptInitParams) { p.Keyslot.Hash = "sha1" },
		"version 1": func(p *header.ReencryptInitParams) { p.Version = 1 },
	}
	for name, mutate := range unsupported {
		t.Run(name, func(t *testing.T) {
			p := f.params()
			mutate(&p)
			if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, p); !errors.Is(err, ErrUnsupported) {
				t.Fatalf("start: %v, want ErrUnsupported", err)
			}
			unchanged(t)
		})
	}

	t.Run("wrong old key at start", func(t *testing.T) {
		if err := f.start(t, reencTestSys(), wrongKey, f.newKey, f.params()); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("start: %v, want ErrWrongKey", err)
		}
		unchanged(t)
	})
	t.Run("new key is the old key", func(t *testing.T) {
		if err := f.start(t, reencTestSys(), f.oldKey, f.oldKey, f.params()); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("start: %v, want ErrInvalidArgument", err)
		}
		unchanged(t)
	})
	t.Run("not in reencryption", func(t *testing.T) {
		if err := f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("run: %v, want ErrInvalidArgument", err)
		}
	})

	// Once started, a run with either key wrong is refused before any write.
	if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
		t.Fatalf("start: %v", err)
	}
	started := f.raw(t, 0, 16<<20+len(f.plain))
	for name, keys := range map[string][2][]byte{
		"wrong old key": {wrongKey, f.newKey},
		"wrong new key": {f.oldKey, wrongKey},
		"swapped keys":  {f.newKey, f.oldKey},
	} {
		t.Run(name, func(t *testing.T) {
			if err := f.run(t, context.Background(), reencTestSys(), keys[0], keys[1]); !errors.Is(err, ErrWrongKey) {
				t.Fatalf("run: %v, want ErrWrongKey", err)
			}
			if !bytes.Equal(f.raw(t, 0, 16<<20+len(f.plain)), started) {
				t.Fatal("a refused run wrote the image")
			}
		})
	}
	t.Run("start twice", func(t *testing.T) {
		if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); !errors.Is(err, ErrInvalidArgument) && !errors.Is(err, ErrUnsupported) {
			t.Fatalf("start: %v, want a refusal", err)
		}
	})
}

// TestReencryptUnsupportedTextsNameTheKindOnce: the texts do not repeat the
// "not supported" that the kind puts in front of them.
func TestReencryptUnsupportedTextsNameTheKindOnce(t *testing.T) {
	const xts = "aes-xts-plain64"
	base := header.ReencryptKeyslot{
		Mode: header.ReencryptModeReencrypt, Direction: header.ReencryptDirectionForward,
		Resilience: header.ReencryptResilienceChecksum, Hash: "sha256", SectorSize: 512,
	}
	if err := checkReencryptSupported(base, xts); err != nil {
		t.Fatalf("the supported base is refused: %v", err)
	}
	for _, tc := range []struct {
		name   string
		edit   func(*header.ReencryptKeyslot)
		cipher string
		want   string
	}{
		{"mode", func(k *header.ReencryptKeyslot) { k.Mode = "encrypt" }, xts, "encrypt mode"},
		{"direction", func(k *header.ReencryptKeyslot) { k.Direction = "backward" }, xts, "backward reencryption"},
		{"hash", func(k *header.ReencryptKeyslot) { k.Hash = "md5" }, xts, `hash "md5"`},
		{"sector size", func(k *header.ReencryptKeyslot) { k.SectorSize = 768 }, xts, "sector size 768"},
		{"resilience", func(k *header.ReencryptKeyslot) { k.Resilience = header.ReencryptResilienceDatashift }, xts, "datashift resilience"},
		{"cipher", func(*header.ReencryptKeyslot) {}, "serpent-xts-plain64", `cipher "serpent-xts-plain64"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := base
			tc.edit(&k)
			err := checkReencryptSupported(k, tc.cipher)
			requireKindOnce(t, err, ErrUnsupported)
			if err != nil && !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%q does not name %q", err, tc.want)
			}
		})
	}
}

// TestReencryptStartRefusesShortDevice: a device too short for its data
// segment is refused before the init header, so the image is unchanged and
// stays out of reencryption.
func TestReencryptStartRefusesShortDevice(t *testing.T) {
	f := newReencFixture(t, 512)
	side := f.side(t, "0")
	short := reencTestPos(t, side.offset) - 512
	if err := os.Truncate(f.path, short); err != nil {
		t.Fatal(err)
	}
	pristine := f.raw(t, 0, int(short))
	if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("start: %v, want ErrInvalidHeader", err)
	}
	if !bytes.Equal(f.raw(t, 0, int(short)), pristine) {
		t.Fatal("a refused start wrote the image")
	}
	_, m, err := readHeaderForTest(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if _, in, err := m.ReencryptState(); err != nil || in {
		t.Fatalf("a refused start left the volume in reencryption (%v)", err)
	}
}

// reencTestAddIntegrity rewrites the header of path with an integrity member
// on every crypt segment, as a cryptsetup --integrity volume carries.
func reencTestAddIntegrity(t *testing.T, path string) {
	t.Helper()

	_, m, err := readHeaderForTest(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	segs, ok := doc["segments"].(map[string]any)
	if !ok {
		t.Fatal("the header JSON has no segments object")
	}
	for _, s := range segs {
		if seg, ok := s.(map[string]any); ok && seg["type"] == "crypt" {
			seg["integrity"] = map[string]any{"type": "hmac(sha256)", "journal_encryption": "none", "journal_integrity": "none"}
		}
	}
	if raw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	writeHeaderJSON(t, path, string(raw))
}

// TestReencryptRefusesIntegrity: a segment with dm-integrity is refused with
// ErrUnsupported before any write, at start and at resume.
func TestReencryptRefusesIntegrity(t *testing.T) {
	t.Run("start", func(t *testing.T) {
		f := newReencFixture(t, 512)
		reencTestAddIntegrity(t, f.path)
		pristine := f.raw(t, 0, 16<<20+len(f.plain))
		if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("start: %v, want ErrUnsupported", err)
		}
		if !bytes.Equal(f.raw(t, 0, 16<<20+len(f.plain)), pristine) {
			t.Fatal("a refused start wrote the image")
		}
	})
	t.Run("resume", func(t *testing.T) {
		f := newReencFixture(t, 512)
		if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
			t.Fatalf("start: %v", err)
		}
		reencTestAddIntegrity(t, f.path)
		pristine := f.raw(t, 0, 16<<20+len(f.plain))
		if err := f.run(t, context.Background(), reencTestSys(), f.oldKey, f.newKey); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("run: %v, want ErrUnsupported", err)
		}
		if !bytes.Equal(f.raw(t, 0, 16<<20+len(f.plain)), pristine) {
			t.Fatal("a refused run wrote the image")
		}
	})
}

// TestReencryptHeaderWriteValidates proves a reencryption header that breaks a
// header-wide rule is refused before a byte of it reaches the device.
func TestReencryptHeaderWriteValidates(t *testing.T) {
	f := newReencFixture(t, 512)
	before, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	lock, dev, err := lockKeyslotDevice(context.Background(), f.path, reencTestSys())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()
	hdr, m, err := header.ReadHeaderCopyFrom(dev.file, header.PrimaryHeaderOffset)
	if err != nil {
		t.Fatal(err)
	}
	seq := hdr.SequenceID
	m.Config.KeyslotsSize = "4097"
	if err := writeReencryptHeader(context.Background(), dev, hdr, m, "write the reencryption init header"); err == nil {
		t.Fatal("a header with a broken keyslots_size was written")
	}
	if hdr.SequenceID != seq {
		t.Fatalf("sequence id %d after the refusal, want %d", hdr.SequenceID, seq)
	}
	after, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the refused header changed the device")
	}
}

// reencMetadataJSON returns the JSON m encodes to.
func reencMetadataJSON(t *testing.T, m *header.Metadata) []byte {
	t.Helper()
	data, err := header.MarshalCanonicalJSON(m)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestReencryptHeaderWriteFailureKeepsHeader: a header write of a rotation
// that is refused or fails before its first byte, in any step, leaves the
// in-memory header and metadata and the device as they were.
func TestReencryptHeaderWriteFailureKeepsHeader(t *testing.T) {
	refused := errors.New("refused step")
	writers := map[string]func(*reencryptRunner) error{
		"checkpoint": func(r *reencryptRunner) error {
			return writeReencryptHeader(context.Background(), r.dev, r.hdr, r.m, "write the post-zone header")
		},
		"finish": func(r *reencryptRunner) error { return r.finish(context.Background()) },
	}
	failures := map[string]struct {
		arrange func(*testing.T, *reencryptRunner)
		want    error
	}{
		"encoding": {func(_ *testing.T, r *reencryptRunner) {
			// More JSON than any header area of the format holds.
			r.m.Tokens["0"] = &header.Token{Type: "x", Keyslots: []string{}, FIDO2Credential: strings.Repeat("A", 5<<20)}
		}, ErrNoSpace},
		"header structure": {func(t *testing.T, r *reencryptRunner) {
			// Every keyslot still fits, but the size is no multiple of 4096.
			size, err := strconv.ParseUint(r.m.Config.KeyslotsSize, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			r.m.Config.KeyslotsSize = strconv.FormatUint(size+1, 10)
		}, ErrInvalidHeader},
		"requirement": {func(_ *testing.T, r *reencryptRunner) {
			// Loading refuses such a header, so it is added to the loaded one.
			r.m.Config.Requirements.Mandatory = append(r.m.Config.Requirements.Mandatory, "future-feature")
		}, ErrUnsupportedRequirement},
		"write step": {func(_ *testing.T, r *reencryptRunner) {
			r.dev.sys.keyslotWriteStep = func(context.Context, *keyslotDevice, string) error { return refused }
		}, refused},
		"seek": {func(t *testing.T, r *reencryptRunner) {
			closed, err := os.Open(os.DevNull)
			if err != nil {
				t.Fatal(err)
			}
			if err := closed.Close(); err != nil {
				t.Fatal(err)
			}
			r.dev.file = closed
		}, os.ErrClosed},
	}
	for writer, write := range writers {
		for name, failure := range failures {
			t.Run(writer+"/"+name, func(t *testing.T) {
				f := newReencFixture(t, 512)
				if err := f.start(t, reencTestSys(), f.oldKey, f.newKey, f.params()); err != nil {
					t.Fatalf("start: %v", err)
				}
				pristine := f.raw(t, 0, 16<<20+len(f.plain))
				err := f.withDevice(t, reencTestSys(), func(dev *keyslotDevice) error {
					r, err := loadReencryptRunner(dev, enclaveFrom(t, f.oldKey), enclaveFrom(t, f.newKey), reencryptRunOptions{maxHotzone: f.zone})
					if err != nil {
						t.Fatal(err)
					}
					file, before := dev.file, *r.hdr
					defer func() { dev.file = file }()
					failure.arrange(t, r)
					m, metadata := r.m, reencMetadataJSON(t, r.m)
					err = write(r)
					if r.m != m || !bytes.Equal(reencMetadataJSON(t, r.m), metadata) {
						t.Error("the failed write changed the in-memory metadata")
					}
					if *r.hdr != before {
						t.Errorf("the failed write changed the in-memory header: sequence id %d, was %d", r.hdr.SequenceID, before.SequenceID)
					}
					return err
				})
				if !errors.Is(err, failure.want) {
					t.Fatalf("got %v, want %v", err, failure.want)
				}
				if !bytes.Equal(f.raw(t, 0, len(pristine)), pristine) {
					t.Fatal("the failed write changed the device")
				}
			})
		}
	}
}
