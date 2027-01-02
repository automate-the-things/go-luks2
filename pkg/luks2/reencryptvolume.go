// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/internal/device"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/fips"
	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/internal/reencryptlive"
	"github.com/jeremyhahn/go-luks2/internal/secret"
	"github.com/jeremyhahn/go-luks2/internal/volkey"
)

// Resilience modes a key rotation accepts for its hot zone, as cryptsetup's
// --resilience names them.
const (
	// ReencryptResilienceChecksum stores one checksum per block of the hot
	// zone. It is cryptsetup's default but not the default here: its
	// recovery needs each block written untorn across a power cut, which a
	// logical sector size does not establish.
	ReencryptResilienceChecksum = header.ReencryptResilienceChecksum
	// ReencryptResilienceJournal stores a copy of the whole hot zone.
	ReencryptResilienceJournal = header.ReencryptResilienceJournal
	// ReencryptResilienceNone stores nothing: a crash inside a hot zone
	// loses that zone's data.
	ReencryptResilienceNone = header.ReencryptResilienceNone
)

// ReencryptParams are the parameters of a key rotation (Volume.Reencrypt).
type ReencryptParams struct {
	// Cipher is the data cipher of the new segment, one of the ciphers
	// Format writes; empty keeps the volume's current cipher.
	Cipher string
	// KeySize is the new volume key size in bits. 0 keeps the current size
	// when Cipher is empty or names the current cipher, and selects 256 bits
	// when Cipher names another one.
	KeySize int
	// Resilience is the hot zone protection: checksum, journal or none.
	// Empty selects journal: no write path this library uses establishes
	// that a block is written untorn across a power cut, and journal
	// recovery does not depend on it. Checksum is used only when asked for
	// explicitly, and a fresh checksum run is refused with ErrUnsupported:
	// a sector torn inside an encryption sector matches no checksum, so
	// its zone could not be recovered. A checksum run another tool started
	// is still resumed.
	Resilience string
	// Keyslots names every active keyslot bound to the current volume key
	// with the credential that opens it. Each is rebound to the new key.
	Keyslots []ReencryptKeyslot
	// Progress, when set, is called after each hot zone is committed. It
	// runs on the caller's goroutine with the volume lock held, so it must
	// not call any Volume method: such a call deadlocks.
	Progress func(ReencryptProgress)
	// Mapping names the volume's active dm-crypt mapping, as
	// dmcrypt.Activate takes it, and rotates the volume while it stays open
	// and mounted. Empty rotates an inactive volume. A name Activate would
	// refuse, or one that is not the volume's own active mapping, is refused
	// before anything is written. So is ReencryptResilienceNone, with
	// ErrUnsupported.
	//
	// The program must import pkg/dmcrypt, which registers the driver that
	// suspends and reloads the mapping; without it the run is refused with
	// ErrUnsupported before anything is written.
	//
	// Nothing but the mapping may use the backing device during the run. A
	// checksum run cryptsetup started is recovered correctly only where the
	// device writes each 512-byte sector whole. Neither is fully checked.
	//
	// A failure, or a crash, after a hot zone's data write leaves the mapping
	// suspended: neither the old nor the new table maps a half-written zone
	// right, so I/O to the volume waits, without a bound, until a
	// ResumeReencrypt with the same Mapping recovers the zone, reloads the
	// mapping and resumes it. No timer resumes it: that would expose the
	// half-written zone.
	Mapping string
}

// ReencryptKeyslot is one keyslot to rebind and the credential that opens
// it.
type ReencryptKeyslot struct {
	Slot int
	Pass enclave.ByteAccess
}

// ReencryptProgress reports a key rotation's progress in bytes of the data
// segment.
type ReencryptProgress struct {
	Done, Total uint64
}

// reencryptTestMaxHotzone caps the hot zone of Reencrypt and
// ResumeReencrypt in bytes; 0 (always, outside tests) leaves cryptsetup's caps.
var reencryptTestMaxHotzone uint64

// reencryptRebind is one old keyslot to rebind and its passphrase.
type reencryptRebind struct {
	slot string
	pass []byte
}

// rebindKeyOptions keeps an old keyslot's KDF for its new-key twin.
func rebindKeyOptions(kdf *header.KDF) *addKeyOptionsForTest {
	opts := &addKeyOptionsForTest{}
	if kdf == nil {
		return opts
	}
	opts.KDFType = kdf.Type
	if kdf.Type == "pbkdf2" {
		// The count is benchmarked again, as cryptsetup's reencrypt init
		// does for a new keyslot of the same PBKDF type.
		opts.Hash = kdf.Hash
		return opts
	}
	if kdf.Time != nil && kdf.Memory != nil && kdf.CPUs != nil {
		opts.Argon2Time, opts.Argon2Memory, opts.Argon2Parallel = *kdf.Time, *kdf.Memory, *kdf.CPUs
	}
	return opts
}

func (p ReencryptParams) resilience() (string, error) {
	switch p.Resilience {
	case "":
		return ReencryptResilienceJournal, nil
	case ReencryptResilienceChecksum, ReencryptResilienceJournal, ReencryptResilienceNone:
		return p.Resilience, nil
	case header.ReencryptResilienceDatashift, header.ReencryptResilienceDatashiftChecksum, header.ReencryptResilienceDatashiftJournal:
		return "", reencryptUnsupported("%s resilience moves the data; a key rotation does not", p.Resilience)
	}
	return "", &errs.Error{Kind: ErrInvalidArgument, Detail: fmt.Sprintf("unknown resilience %q", p.Resilience)}
}

// reencryptAtomicResilience refuses an explicit checksum resilience where
// the device does not write a whole encryption sector atomically: a crash
// that tears a 4096-byte sector on a device writing 512 bytes at a time
// leaves old and new ciphertext in one block, and checksum recovery would
// commit it corrupted. Journal and none pass unchanged.
func reencryptAtomicResilience(dev *keyslotDevice, seg *header.Segment, resilience string) (string, error) {
	if resilience != ReencryptResilienceChecksum {
		return resilience, nil
	}
	if seg.SectorSize <= 0 {
		return "", &errs.Error{Kind: ErrInvalidHeader, Detail: "the data segment has no sector size"}
	}
	if err := reencryptChecksumBlockAtomic(dev, uint64(seg.SectorSize)); err != nil {
		return "", err
	}
	return resilience, nil
}

// reencryptCipherChoice resolves the new segment cipher and key size against
// the table Format writes.
func reencryptCipherChoice(cur string, curKeyBits int, p ReencryptParams) (string, int, error) {
	cipher, bits := p.Cipher, p.KeySize
	if cipher == "" {
		cipher = cur
	}
	if bits == 0 {
		bits = curKeyBits
		if sizes := formatCiphers[cipher]; p.Cipher != "" && p.Cipher != cur && len(sizes) > 0 {
			bits = sizes[0]
		}
	}
	if sizes, ok := formatCiphers[cipher]; !ok || !slices.Contains(sizes, bits) {
		return "", 0, &errs.Error{Kind: ErrUnsupported, Detail: fmt.Sprintf(
			"%s with a %d-bit key; a rotation writes aes-xts-plain64 (256 or 512 bits) and aes-cbc-essiv:sha256 (256 bits)", cipher, bits)}
	}
	return cipher, bits, nil
}

// reencryptFIPSCipher refuses a destination cipher FIPS mode does not approve
// for data encryption. The error matches ErrFIPSNotApproved and ErrUnsupported.
func reencryptFIPSCipher(mode fips.Mode, cipher string) error {
	if !mode || cipher == "aes-xts-plain64" {
		return nil
	}
	return &errs.Error{Kind: ErrFIPSNotApproved, Detail: cipher + " is not FIPS-approved for data encryption", Err: ErrUnsupported}
}

// Reencrypt rotates the volume key: it re-encrypts the data segment in place
// under a newly generated key, rebinds every keyslot of the current key to
// the new one, and returns the new key. The run keeps cryptsetup's on-disk
// reencryption state, so an interrupted run resumes with ResumeReencrypt or
// with cryptsetup reencrypt --resume-only, after cryptsetup repair <device>
// when the run stopped inside its hot zone.
//
// Without p.Mapping the volume must be inactive: a mapped or mounted one is
// refused with ErrDeviceInUse. With p.Mapping the volume stays open, and
// mounted, while its key is replaced. Every parameter is checked before
// anything is written.
//
// A data segment that carries integrity (dm-integrity under dm-crypt) is
// refused with ErrUnsupported before any header write: a sector rewrite
// would destroy its tags, and cryptsetup does not reencrypt such a segment
// either.
func (v *Volume) Reencrypt(ctx context.Context, key *Key, p ReencryptParams) (*Key, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	const op = "Volume.Reencrypt"
	if err := v.checkOpen(op); err != nil {
		return nil, err
	}
	if err := v.checkWritable(op); err != nil {
		return nil, err
	}
	if key == nil {
		return nil, errAt(op, v.path, &errs.Error{Kind: ErrInvalidArgument, Detail: "key is required"})
	}
	resilience, err := p.resilience()
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	if len(p.Keyslots) == 0 {
		return nil, errAt(op, v.path, &errs.Error{Kind: ErrInvalidArgument, Detail: "every keyslot of the volume key must be named with its credential"})
	}

	locked, err := v.lockFor(ctx, device.LockExclusive)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	defer func() { _ = locked.Unlock() }()
	dev, err := v.keyslotDeviceFor(locked)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	// A run without a mapping claims the device exclusively, so a mapped or
	// mounted volume fails with ErrDeviceInUse; an online run shares the
	// device with the mapping it names.
	mapping := p.Mapping
	if mapping == "" {
		claimed, err := locked.Claim(ctx, "reencrypt the volume", os.O_RDWR|os.O_EXCL, v.sys.openFile)
		if err != nil {
			return nil, errAt(op, v.path, err)
		}
		defer func() { _ = claimed.Close() }()
	}
	if err := reencryptFromMedium(dev); err != nil {
		return nil, errAt(op, v.path, err)
	}
	hdr, m, err := readHeaderForRun(dev)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	if _, in, err := m.ReencryptState(); err != nil || in {
		return nil, errAt(op, v.path, &errs.Error{Kind: ErrInvalidArgument, Detail: "the volume is already in reencryption; use ResumeReencrypt", Err: err})
	}
	if len(m.Segments) != 1 {
		return nil, errAt(op, v.path, reencryptUnsupported("a header with %d segments; reencryption starts from one", len(m.Segments)))
	}
	var seg *header.Segment
	var segID string
	for id, s := range m.Segments {
		seg, segID = s, id
	}
	if resilience, err = reencryptAtomicResilience(dev, seg, resilience); err != nil {
		return nil, errAt(op, v.path, err)
	}

	oldKey, err := cloneKeyEnclave(op, v, key)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	defer v.sys.custody.Release(oldKey)
	curBits := 0
	if err := secret.Borrow(op, oldKey, func(b []byte) error { curBits = len(b) * 8; return nil }); err != nil {
		return nil, errAt(op, v.path, err)
	}
	cipher, bits, err := reencryptCipherChoice(seg.Encryption, curBits, p)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	if err := reencryptFIPSCipher(v.sys.fipsMode(), cipher); err != nil {
		return nil, errAt(op, v.path, err)
	}

	planned := reencryptPlannedSegments(m, segID, cipher)
	if mapping != "" {
		if err := checkLiveTarget(ctx, dev, hdr, planned, liveTargetParams{prevID: segID, finalID: reencryptPlannedID, resilience: resilience,
			mapping: mapping, oldKeySize: curBits / 8, newKeySize: bits / 8}); err != nil {
			return nil, errAt(op, v.path, err)
		}
	}

	if err := checkRebindCoverage(ctx, dev, m, segID, oldKey, p.Keyslots); err != nil {
		return nil, errAt(op, v.path, err)
	}

	newKey, err := custody.Random("master key", bits/8, v.sys.cryptoRand)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	init := header.ReencryptInitParams{
		Keyslot: header.ReencryptKeyslot{
			Mode:       header.ReencryptModeReencrypt,
			Direction:  header.ReencryptDirectionForward,
			Resilience: resilience,
		},
		Encryption: cipher,
		SectorSize: seg.SectorSize,
		Version:    2,
	}
	if resilience == ReencryptResilienceChecksum {
		init.Keyslot.Hash = "sha256"
		size := seg.SectorSize
		if size < 0 || uint64(size) > math.MaxUint32 {
			return nil, errAt(op, v.path, &errs.Error{Kind: ErrInvalidHeader, Detail: fmt.Sprintf("segment %s sector size %d", segID, size)})
		}
		init.Keyslot.SectorSize = uint32(size)
	}

	// The mapping is pinned before the first write, and the run keeps that
	// pin: a mapping that cannot be opened leaves both header copies and
	// every keyslot as they were.
	var live reencryptlive.Mapping
	if mapping != "" {
		if live, err = openPlannedMapping(ctx, dev, hdr, planned, mapping, segID, oldKey, newKey); err != nil {
			v.sys.custody.Release(newKey)
			return nil, errAt(op, v.path, err)
		}
	}
	err = borrowPasses(op, p.Keyslots, nil, func(rebind []reencryptRebind) error {
		return reencryptStart(ctx, dev, oldKey, newKey, rebind, init)
	})
	if err != nil {
		if live != nil {
			err = errors.Join(err, live.Close())
		}
		v.sys.custody.Release(newKey)
		return nil, errAt(op, v.path, err)
	}
	if err := reencryptRun(ctx, dev, oldKey, newKey, reencryptRunOptions{progress: p.Progress, maxHotzone: reencryptTestMaxHotzone, mapping: mapping, live: live}); err != nil {
		v.sys.custody.Release(newKey)
		return nil, errAt(op, v.path, err)
	}
	return volkey.New(newKey, -1), nil
}

// checkRebindCoverage refuses, before any write, a keyslot list that does
// not name every active keyslot of the old key exactly once, or a
// credential that does not open its slot.
func checkRebindCoverage(ctx context.Context, dev *keyslotDevice, m *header.Metadata, segID string, oldKey enclave.ByteAccess, slots []ReencryptKeyslot) error {
	var bound []string
	for _, id := range sortedDigestIDs(m.Digests) {
		d := m.Digests[id]
		if d == nil || !slices.Contains(d.Segments, segID) {
			continue
		}
		if _, matched := evaluateDigest(oldKey, d, dev.sys.fipsMode); matched {
			bound = append(bound, d.Keyslots...)
		}
	}
	if len(bound) == 0 {
		return &errs.Error{Kind: ErrWrongKey, Detail: "the key does not match the digest of the data segment"}
	}
	named := map[string]bool{}
	for _, k := range slots {
		id := strconv.Itoa(k.Slot)
		if named[id] {
			return &errs.Error{Kind: ErrInvalidArgument, Detail: fmt.Sprintf("keyslot %d is named twice", k.Slot)}
		}
		named[id] = true
		if !slices.Contains(bound, id) {
			return &errs.Error{Kind: ErrInvalidArgument, Detail: fmt.Sprintf("keyslot %d is not an active keyslot of the volume key", k.Slot)}
		}
		if k.Pass == nil {
			return &errs.Error{Kind: ErrInvalidArgument, Detail: fmt.Sprintf("keyslot %d has no credential", k.Slot)}
		}
	}
	for _, id := range bound {
		if !named[id] {
			return &errs.Error{Kind: ErrInvalidArgument, Detail: fmt.Sprintf("keyslot %s of the volume key is not named; every keyslot is rebound", id)}
		}
	}
	for _, k := range slots {
		id := strconv.Itoa(k.Slot)
		err := secret.Borrow("Volume.Reencrypt", k.Pass, func(b []byte) error {
			got, err := unlockKeyslotFrom(ctx, dev.reader(), id, b, m.Keyslots[id], m.Digests, m.Segments, dev.sys)
			if err != nil {
				return err
			}
			custody.Release(got)
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// readHeaderForRun reads the current header copy for a rotation's
// preflight and repairs nothing: the mapping, the key, the cipher and the
// credentials are checked first, and a refused run must leave the volume
// byte for byte as it was. A stale copy is repaired by the run's first write
// step, after every check has passed.
func readHeaderForRun(dev *keyslotDevice) (*header.BinaryHeader, *header.Metadata, error) {
	cur, err := readCurrentHeader(dev.reader())
	if err != nil {
		return nil, nil, err
	}
	return cur.Header, cur.Metadata, nil
}

// borrowPasses borrows every credential at once and hands them to fn.
func borrowPasses(op string, slots []ReencryptKeyslot, acc []reencryptRebind, fn func([]reencryptRebind) error) error {
	if len(acc) == len(slots) {
		return fn(acc)
	}
	k := slots[len(acc)]
	return secret.Borrow(op, k.Pass, func(b []byte) error {
		return borrowPasses(op, slots, append(acc, reencryptRebind{slot: strconv.Itoa(k.Slot), pass: b}), fn)
	})
}

// ResumeReencrypt continues an interrupted key rotation, whether this
// package or cryptsetup started it. pass opens a keyslot of the old and of
// the new volume key, as cryptsetup reencrypt --resume-only requires. Only
// p.Progress and p.Mapping may be set; the run's other parameters are the
// ones on disk.
//
// Without p.Mapping the volume must be inactive, as for Reencrypt. With it
// the run continues over the active mapping, which an interrupted online run
// may have left suspended. An online run whose mapping is gone, as after a
// power cut, resumes without one.
func (v *Volume) ResumeReencrypt(ctx context.Context, pass enclave.ByteAccess, p ReencryptParams) (*Key, error) {
	const op = "Volume.ResumeReencrypt"
	if p.Cipher != "" || p.KeySize != 0 || p.Resilience != "" || len(p.Keyslots) != 0 {
		return nil, errAt(op, v.path, &errs.Error{Kind: ErrInvalidArgument, Detail: "a resumed rotation takes its parameters from the header; only Progress and Mapping may be set"})
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpen(op); err != nil {
		return nil, err
	}
	if err := v.checkWritable(op); err != nil {
		return nil, err
	}
	if pass == nil {
		return nil, errAt(op, v.path, &errs.Error{Kind: ErrInvalidArgument, Detail: "a passphrase is required"})
	}
	locked, err := v.lockFor(ctx, device.LockExclusive)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	defer func() { _ = locked.Unlock() }()
	dev, err := v.keyslotDeviceFor(locked)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	// A run without a mapping claims the device exclusively, so a mapped or
	// mounted volume fails with ErrDeviceInUse; an online run shares the
	// device with the mapping it names.
	mapping := p.Mapping
	if mapping == "" {
		claimed, err := locked.Claim(ctx, "reencrypt the volume", os.O_RDWR|os.O_EXCL, v.sys.openFile)
		if err != nil {
			return nil, errAt(op, v.path, err)
		}
		defer func() { _ = claimed.Close() }()
	}
	if err := reencryptFromMedium(dev); err != nil {
		return nil, errAt(op, v.path, err)
	}
	hdr, m, err := readHeaderForRun(dev)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	state, in, err := m.ReencryptState()
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	if !in {
		return nil, errAt(op, v.path, &errs.Error{Kind: ErrInvalidArgument, Detail: "the volume is not in reencryption"})
	}
	if err := checkReencryptSupported(state.Keyslot, segmentEncryption(m, state.BackupFinal)); err != nil {
		return nil, errAt(op, v.path, err)
	}
	// A run started outside FIPS mode writes no non-approved ciphertext in
	// a FIPS process: the recorded destination meets the policy a fresh
	// rotation applies, before any repair, recovery or reload.
	if err := reencryptFIPSCipher(v.sys.fipsMode(), segmentEncryption(m, state.BackupFinal)); err != nil {
		return nil, errAt(op, v.path, err)
	}

	// As cryptsetup reencrypt --resume-only: one passphrase opens a keyslot
	// of the old key and a keyslot of the new one.
	var oldKey, newKey enclave.ByteAccess
	newSlot := -1
	err = secret.Borrow(op, pass, func(b []byte) error {
		var uerr error
		if oldKey, _, uerr = unlockDigestWith(ctx, dev, m, state.OldDigest, b); uerr != nil {
			return uerr
		}
		newKey, newSlot, uerr = unlockDigestWith(ctx, dev, m, state.NewDigest, b)
		return uerr
	})
	if oldKey != nil {
		defer v.sys.custody.Release(oldKey)
	}
	if err != nil {
		if newKey != nil {
			v.sys.custody.Release(newKey)
		}
		return nil, errAt(op, v.path, err)
	}
	if mapping != "" {
		// Checked once the keys are known: a table an interrupted run left
		// pending names them by their size.
		if err := checkLiveTarget(ctx, dev, hdr, m, liveTargetParams{prevID: state.BackupPrevious, finalID: state.BackupFinal,
			resilience: state.Keyslot.Resilience, mapping: mapping, oldKeySize: oldKey.Size(), newKeySize: newKey.Size(), resume: true}); err != nil {
			v.sys.custody.Release(newKey)
			return nil, errAt(op, v.path, err)
		}
	}
	if err := reencryptRun(ctx, dev, oldKey, newKey, reencryptRunOptions{progress: p.Progress, maxHotzone: reencryptTestMaxHotzone, mapping: mapping, resume: true}); err != nil {
		v.sys.custody.Release(newKey)
		return nil, errAt(op, v.path, err)
	}
	return volkey.New(newKey, newSlot), nil
}

func segmentEncryption(m *header.Metadata, id string) string {
	if s := m.Segments[id]; s != nil {
		return s.Encryption
	}
	return ""
}

// unlockDigestWith opens the first keyslot of a digest the passphrase
// unlocks and returns its key and slot.
func unlockDigestWith(ctx context.Context, dev *keyslotDevice, m *header.Metadata, digestID string, pass []byte) (enclave.ByteAccess, int, error) {
	d := m.Digests[digestID]
	if d == nil {
		return nil, -1, &errs.Error{Kind: ErrInvalidHeader, Detail: fmt.Sprintf("digest %q is missing", digestID)}
	}
	ids := slices.Clone(d.Keyslots)
	slices.SortFunc(ids, func(a, b string) int {
		x, _ := strconv.Atoi(a)
		y, _ := strconv.Atoi(b)
		return x - y
	})
	var last error
	for _, id := range ids {
		ks := m.Keyslots[id]
		if ks == nil || ks.Type != "luks2" {
			continue
		}
		key, err := unlockKeyslotFrom(ctx, dev.reader(), id, pass, ks, m.Digests, m.Segments, dev.sys)
		if err == nil {
			slot, _ := strconv.Atoi(id)
			return key, slot, nil
		}
		last = err
	}
	return nil, -1, &errs.Error{Kind: ErrWrongKey, Detail: "no keyslot of the reencryption opens with the passphrase", Err: last}
}
