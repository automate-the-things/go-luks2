// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"math"
	"os"
	"slices"
	"strconv"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/internal/areacipher"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/internal/reencryptlive"
	"github.com/jeremyhahn/go-luks2/internal/secret"
)

// The online reencryption data path: the init header, the chunked rewrite
// with a checkpoint after each hot zone, and the resume after a crash at any
// checkpoint. It follows cryptsetup's lib/luks2/luks2_reencrypt.c and is cut
// to key rotation: reencrypt mode, forward direction, checksum resilience
// (cryptsetup's default for reencrypt) and an aes-xts-plain64 data cipher.
// Everything else is refused with ErrUnsupported before anything is written.
// Nothing here is exported yet.

const (
	// reencryptMaxHotzoneLength is LUKS2_REENCRYPT_MAX_HOTZONE_LENGTH, the
	// hard cap reencrypt_length puts on a hot zone.
	reencryptMaxHotzoneLength = 1 << 30
	// reencryptNoneHotzoneLength is the hot zone under none resilience,
	// which no keyslot area bounds; it bounds the memory of one zone.
	reencryptNoneHotzoneLength = 32 << 20
	// reencryptDataCipher is the default data cipher of a rotation's tests.
	reencryptDataCipher = "aes-xts-plain64"
	// reencryptIVUnit is the unit plain64 counts in: the 512-byte sector.
	reencryptIVUnit = 512
)

// reencryptRunOptions are the knobs of a run.
type reencryptRunOptions struct {
	// maxHotzone caps the hot zone in bytes, as params->max_hotzone_size
	// does in reencrypt_length; 0 leaves only cryptsetup's own caps.
	maxHotzone uint64
	// progress, when set, is called after each committed hot zone.
	progress func(ReencryptProgress)
	// mapping, when set, names the volume's active dm-crypt mapping: the
	// run suspends it around each hot zone and reloads it with the zone
	// under the new key before resuming it (online reencryption).
	mapping string
	// live, when set, is the mapping openLiveMapping opened before the init
	// header was written; the run drives and closes it, and opens none.
	live reencryptlive.Mapping
	// resume marks the recovery of an interrupted run (ResumeReencrypt):
	// only then may the mapping be found suspended, or carry the pending
	// table the interrupted run loaded.
	resume bool
}

func reencryptUnsupported(format string, a ...any) error {
	return &errs.Error{Kind: ErrUnsupported, Detail: fmt.Sprintf(format, a...)}
}

// reencryptChecksumHash is the hash of the checksum resilience
// (rp->p.csum.ch in reencrypt_protection_init).
func reencryptChecksumHash(name string) (func() hash.Hash, error) {
	switch name {
	case "sha256":
		return sha256.New, nil
	case "sha384":
		return sha512.New384, nil
	case "sha512":
		return sha512.New, nil
	}
	return nil, reencryptUnsupported("checksum resilience hash %q; the supported hashes are sha256, sha384 and sha512", name)
}

// checkReencryptSupported refuses every reencryption this slice does not
// implement, before anything is written.
func checkReencryptSupported(k header.ReencryptKeyslot, newEncryption string) error {
	if k.Mode != header.ReencryptModeReencrypt {
		return reencryptUnsupported("%s mode reencryption; the one supported mode is reencrypt (key rotation)", k.Mode)
	}
	if k.Direction != header.ReencryptDirectionForward {
		return reencryptUnsupported("%s reencryption; the one supported direction is forward", k.Direction)
	}
	switch k.Resilience {
	case header.ReencryptResilienceChecksum:
		if _, err := reencryptChecksumHash(k.Hash); err != nil {
			return err
		}
		if k.SectorSize < reencryptIVUnit || k.SectorSize&(k.SectorSize-1) != 0 {
			return reencryptUnsupported("checksum sector size %d; it must be a power of two of at least %d", k.SectorSize, reencryptIVUnit)
		}
	case header.ReencryptResilienceJournal, header.ReencryptResilienceNone:
	default:
		return reencryptUnsupported("%s resilience; the supported ones are checksum, journal and none", k.Resilience)
	}
	if _, ok := formatCiphers[newEncryption]; !ok {
		return reencryptUnsupported("data cipher %q for reencryption; the supported ciphers are aes-xts-plain64 and aes-cbc-essiv:sha256", newEncryption)
	}
	return nil
}

// reencryptSide is one side of the rewrite: the backup-previous segment the
// data is read from, or the backup-final segment it is written to.
type reencryptSide struct {
	// offset is the segment's byte offset, at most math.MaxInt64.
	offset      uint64
	ivTweak     uint64
	sectorSize  int
	sectorBytes uint64
	transform   areacipher.Transform
}

func reencryptSideOf(m *header.Metadata, id string, sys volumeSys) (reencryptSide, error) {
	seg := m.Segments[id]
	if seg == nil {
		return reencryptSide{}, &errs.Error{Kind: ErrInvalidHeader, Detail: fmt.Sprintf("segment %q is missing", id)}
	}
	if _, ok := formatCiphers[seg.Encryption]; seg.Type != "crypt" || !ok {
		return reencryptSide{}, reencryptUnsupported("segment %s is %s %q; only crypt aes-xts-plain64 or aes-cbc-essiv:sha256 is supported for reencryption", id, seg.Type, seg.Encryption)
	}
	// A dm-integrity segment holds tags interleaved with the data; a plain
	// sector rewrite would destroy them, so it is refused before any write.
	if seg.HasIntegrity() {
		return reencryptSide{}, reencryptUnsupported("segment %s carries integrity; reencryption of an integrity-protected volume", id)
	}
	transform, ok := areacipher.Parse(seg.Encryption)
	if !ok {
		return reencryptSide{}, reencryptUnsupported("data cipher %q", seg.Encryption)
	}
	offset, err := strconv.ParseUint(seg.Offset, 10, 64)
	if err == nil && offset > math.MaxInt64 {
		err = strconv.ErrRange
	}
	if err != nil {
		return reencryptSide{}, &errs.Error{Kind: ErrInvalidHeader, Detail: fmt.Sprintf("segment %s offset %q", id, seg.Offset), Err: err}
	}
	tweak, err := strconv.ParseUint(seg.IVTweak, 10, 64)
	if err != nil {
		return reencryptSide{}, &errs.Error{Kind: ErrInvalidHeader, Detail: fmt.Sprintf("segment %s iv_tweak %q", id, seg.IVTweak), Err: err}
	}
	size := seg.SectorSize
	if size < reencryptIVUnit || size > 4096 || size&(size-1) != 0 {
		return reencryptSide{}, &errs.Error{Kind: ErrInvalidHeader, Detail: fmt.Sprintf("segment %s sector size %d", id, size)}
	}
	return reencryptSide{offset: offset, ivTweak: tweak, sectorSize: size, sectorBytes: uint64(size), transform: transform.WithFIPS(sys.fipsMode())}, nil
}

// reencryptFileOffset converts a byte position on the device to a file
// offset, refusing one past the largest offset a file can address.
func reencryptFileOffset(pos uint64) (int64, error) {
	if pos > math.MaxInt64 {
		return 0, &errs.Error{Kind: ErrInvalidHeader, Detail: "a data position past the largest file offset"}
	}
	return int64(pos), nil
}

// reencryptFromMedium syncs the device, then evicts its cached pages, so
// every byte a rotation reads comes off the medium. A dm-crypt mapping of the
// same device (cryptsetup open, or this library's) writes past the device's
// page cache, so a page cached before such a write -- by a udev probe, a
// header read's readahead -- still holds the earlier ciphertext, and a run
// that read it would re-encrypt stale data under the new key.
func reencryptFromMedium(dev *keyslotDevice) error {
	if err := dev.sys.syncDevice(dev.file); err != nil {
		return &errs.Error{Kind: ErrIO, Detail: "failed to make what an earlier write left in the page cache durable before reading", Err: err}
	}
	if err := dev.sys.dropDeviceCache(dev.file); err != nil {
		return &errs.Error{Kind: ErrIO, Detail: "failed to evict the device's cached pages before reading the data", Err: err}
	}
	return nil
}

// reencryptDataSize returns the byte length of the data segment seg that
// starts at offset: its fixed size, or for a dynamic segment the device size
// (BLKGETSIZE64 on a block device) less the offset. The whole segment must
// fit a file offset.
func reencryptDataSize(f *os.File, seg *header.Segment, offset uint64) (uint64, error) {
	var size uint64
	if seg.Size == "dynamic" {
		devSize, err := deviceSizeFromFile(f)
		if err != nil {
			return 0, &errs.Error{Kind: ErrIO, Detail: "failed to size the device", Err: err}
		}
		if devSize < 0 {
			return 0, &errs.Error{Kind: ErrIO, Detail: "the device reports a negative size"}
		}
		end := uint64(devSize)
		if end < offset {
			return 0, &errs.Error{Kind: ErrInvalidHeader, Detail: "the data segment starts past the end of the device"}
		}
		size = end - offset
	} else {
		var err error
		if size, err = strconv.ParseUint(seg.Size, 10, 64); err != nil {
			return 0, &errs.Error{Kind: ErrInvalidHeader, Detail: fmt.Sprintf("segment size %q", seg.Size), Err: err}
		}
	}
	if offset > math.MaxInt64 || size > math.MaxInt64-offset {
		return 0, &errs.Error{Kind: ErrInvalidHeader, Detail: "the data segment ends past the largest file offset"}
	}
	return size, nil
}

// firstIV is the dm-crypt IV of the sector at byte rel of the segment:
// plain64 counts 512-byte units from iv_tweak whatever the sector size: a
// LUKS2 segment never carries iv_large_sectors (cryptsetup sets it only for
// plain and BITLK, and its reencryption storage runs without large IVs).
func (s reencryptSide) firstIV(rel uint64) uint64 {
	return s.ivTweak + rel/reencryptIVUnit
}

// crypt decrypts or encrypts buf in place, buf lying at byte rel of the
// segment, as crypt_storage_wrapper_decrypt/_encrypt do.
func (s reencryptSide) crypt(key enclave.ByteAccess, buf []byte, rel uint64, decrypt bool) error {
	return secret.Borrow("volume key", key, func(k []byte) error {
		if decrypt {
			return s.transform.DecryptSectors(custody, buf, buf, k, s.sectorSize, s.firstIV(rel))
		}
		return s.transform.EncryptSectors(custody, buf, buf, k, s.sectorSize, s.firstIV(rel))
	})
}

// reencryptVerificationMetadata is the metadata half of
// reencrypt_assembly_verification_data (lib/luks2/luks2_reencrypt_digest.c):
// reenc_keyslot_serialize, then backup_segments_serialize.
func reencryptVerificationMetadata(m *header.Metadata, s *header.ReencryptState) ([]byte, error) {
	bad := func(format string, a ...any) error {
		return &errs.Error{Kind: ErrInvalidHeader, Detail: "reencryption verification data: " + fmt.Sprintf(format, a...)}
	}
	var b []byte
	str := func(v string) error {
		if v == "" {
			return bad("an empty string member")
		}
		b = append(b, v...)
		return nil
	}
	u64 := func(v string) error {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return bad("%q is not a number", v)
		}
		b = binary.BigEndian.AppendUint64(b, n)
		return nil
	}

	ks := m.Keyslots[s.KeyslotID]
	if ks == nil || ks.Area == nil {
		return nil, bad("reencrypt keyslot %s has no area", s.KeyslotID)
	}
	switch s.Keyslot.Resilience {
	case header.ReencryptResilienceChecksum, header.ReencryptResilienceJournal, header.ReencryptResilienceNone:
	default:
		return nil, reencryptUnsupported("%s resilience; the supported ones are checksum, journal and none", s.Keyslot.Resilience)
	}
	if ks.Area.Type != s.Keyslot.Resilience {
		return nil, bad("reencrypt keyslot area type %q for %s resilience", ks.Area.Type, s.Keyslot.Resilience)
	}
	// reenc_keyslot_serialize: j_journal (journal and none) is mode,
	// direction, area type, offset, size; j_checksum adds hash, sector_size.
	for _, err := range []error{str(s.Keyslot.Mode), str(s.Keyslot.Direction), str(ks.Area.Type), u64(ks.Area.Offset), u64(ks.Area.Size)} {
		if err != nil {
			return nil, err
		}
	}
	if s.Keyslot.Resilience == header.ReencryptResilienceChecksum {
		if err := str(s.Keyslot.Hash); err != nil {
			return nil, err
		}
		b = binary.BigEndian.AppendUint32(b, s.Keyslot.SectorSize)
	}

	// backup_segments_serialize: previous, final, then moved when present.
	for _, id := range []string{s.BackupPrevious, s.BackupFinal, s.BackupMoved} {
		if id == "" {
			continue
		}
		seg := m.Segments[id]
		if seg == nil {
			return nil, bad("backup segment %s is missing", id)
		}
		if err := str(seg.Type); err != nil {
			return nil, err
		}
		if err := u64(seg.Offset); err != nil {
			return nil, err
		}
		// JX64: "dynamic" is serialized as the string.
		if seg.Size == "dynamic" {
			b = append(b, seg.Size...)
		} else if err := u64(seg.Size); err != nil {
			return nil, err
		}
		switch seg.Type {
		case "linear":
		case "crypt":
			if err := u64(seg.IVTweak); err != nil {
				return nil, err
			}
			if err := str(seg.Encryption); err != nil {
				return nil, err
			}
			size := seg.SectorSize
			if size < 0 || uint64(size) > math.MaxUint32 {
				return nil, bad("backup segment %s sector size %d", id, size)
			}
			b = binary.BigEndian.AppendUint32(b, uint32(size))
		default:
			return nil, bad("backup segment %s has type %q", id, seg.Type)
		}
	}
	return b, nil
}

// reencryptVerificationData is reencrypt_assembly_verification_data for
// reencrypt mode: 'v', '0'+version, the old key, the new key, then the
// metadata. It holds both volume keys, so it lives in custody.
func reencryptVerificationData(m *header.Metadata, s *header.ReencryptState, oldKey, newKey enclave.ByteAccess) (enclave.ByteAccess, error) {
	tag := 0x30 + s.Version
	if tag < 0x31 || tag > 0xff {
		return nil, reencryptUnsupported("reencryption version %d", s.Version)
	}
	tagByte := byte(tag)
	meta, err := reencryptVerificationMetadata(m, s)
	if err != nil {
		return nil, err
	}
	data, err := custody.New("reencryption verification data", 2+oldKey.Size()+newKey.Size()+len(meta))
	if err != nil {
		return nil, err
	}
	err = secret.Borrow("reencryption verification data", data, func(dst []byte) error {
		dst[0], dst[1] = 0x76, tagByte
		n := 2
		for _, k := range []enclave.ByteAccess{oldKey, newKey} {
			if err := secret.Borrow("volume key", k, func(b []byte) error {
				n += copy(dst[n:], b)
				return nil
			}); err != nil {
				return err
			}
		}
		copy(dst[n:], meta)
		return nil
	})
	if err != nil {
		custody.Release(data)
		return nil, err
	}
	return data, nil
}

// reencryptDigestVerify is LUKS2_reencrypt_digest_verify: the verification
// digest must attest the keys and the reencryption metadata.
func reencryptDigestVerify(m *header.Metadata, s *header.ReencryptState, oldKey, newKey enclave.ByteAccess, sys volumeSys) error {
	if s.Version < 2 || s.VerificationDigest == "" {
		return reencryptUnsupported("reencryption version %d carries no verification digest", s.Version)
	}
	data, err := reencryptVerificationData(m, s, oldKey, newKey)
	if err != nil {
		return err
	}
	defer custody.Release(data)
	if _, matched := evaluateDigest(data, m.Digests[s.VerificationDigest], sys.fipsMode); !matched {
		return &errs.Error{Kind: ErrWrongKey, Detail: "the volume keys do not match the reencryption verification digest"}
	}
	return nil
}

func digestFromKDF(kdf *header.KDF, value string) *header.Digest {
	return &header.Digest{Type: kdf.Type, Keyslots: []string{}, Segments: []string{}, Hash: kdf.Hash,
		Iterations: *kdf.Iterations, Salt: kdf.Salt, Digest: value}
}

func freeDigestID(m *header.Metadata) string {
	for i := 0; ; i++ {
		if id := strconv.Itoa(i); m.Digests[id] == nil {
			return id
		}
	}
}

// writeReencryptHeader commits a header that declares the online-reencrypt
// requirement. The normal write path refuses that requirement, so this one
// encodes around the guard; it is the only writer that may.
func writeReencryptHeader(ctx context.Context, dev *keyslotDevice, hdr *header.BinaryHeader, m *header.Metadata, op string) error {
	jsonData, area, err := encodeReencryptHeader(hdr, m)
	if err != nil {
		return err
	}
	return writeEncodedReencryptHeader(ctx, dev, hdr, jsonData, area, op)
}

// encodeReencryptHeader encodes m for the header area of hdr, writing
// nothing: a failure here is certain to have left the medium as it was.
func encodeReencryptHeader(hdr *header.BinaryHeader, m *header.Metadata) ([]byte, int, error) {
	if err := m.CheckRequirementsImplementedInReencryption(); err != nil {
		return nil, 0, err
	}
	jsonData, area, err := header.EncodeMetadataIgnoringRequirements(hdr, m)
	if err != nil {
		return nil, 0, reclassifyMetadataTooLarge(err)
	}
	// Only the requirement check is bypassed: an in-progress header still
	// keeps every header-wide rule, so a broken one never reaches the device.
	if err := header.ValidateHeaderWideStructure(area, m); err != nil {
		return nil, 0, err
	}
	return jsonData, area, nil
}

// writeEncodedReencryptHeader writes a header encodeReencryptHeader
// encoded, under the next sequence id. The id is raised right before the
// write: a failure before that leaves hdr as it was. Once the write has begun
// the medium may hold the raised id, so hdr keeps it whatever happens.
func writeEncodedReencryptHeader(ctx context.Context, dev *keyslotDevice, hdr *header.BinaryHeader, jsonData []byte, area int, op string) error {
	if err := dev.sys.keyslotWriteStep(ctx, dev, op); err != nil {
		return err
	}
	// WriteEncodedHeader seeks here itself; seeking first makes a device that
	// cannot seek fail before the id goes up.
	if _, err := dev.file.Seek(header.PrimaryHeaderOffset, io.SeekStart); err != nil {
		return &errs.Error{Kind: ErrIO, Detail: "failed to seek to the primary header", Err: err}
	}
	hdr.SequenceID++
	return reclassifyMetadataTooLarge(header.WriteEncodedHeader(dev.file, hdr, jsonData, area, dev.sys.syncDevice))
}

// reencryptStart writes the init header of a key rotation, in the order of
// cryptsetup's reencrypt_init (lib/luks2/luks2_reencrypt.c): an unbound
// digest for the new key with its passphrase keyslot (crypt_keyslot_add_by_key
// with CRYPT_VOLUME_KEY_NO_SEGMENT), the backup segments and the reencrypt
// keyslot (header.ReencryptInit), the verification digest
// (LUKS2_keyslot_reencrypt_digest_create), and the requirement flag. The
// caller holds the device lock. p.NewDigest and p.VerificationDigest and
// their ids are filled here.
func reencryptStart(ctx context.Context, dev *keyslotDevice, oldKey, newKey enclave.ByteAccess, rebind []reencryptRebind, p header.ReencryptInitParams) error {
	if err := checkReencryptSupported(p.Keyslot, p.Encryption); err != nil {
		return err
	}
	if p.Version < 2 {
		return reencryptUnsupported("reencryption version %d carries no verification digest", p.Version)
	}
	hdr, m, err := dev.readHeader()
	if err != nil {
		return err
	}
	if _, in, err := m.ReencryptState(); err != nil || in {
		return &errs.Error{Kind: ErrInvalidArgument, Detail: "the volume is already in reencryption", Err: err}
	}
	if len(m.Segments) != 1 {
		return reencryptUnsupported("a header with %d segments; reencryption starts from one", len(m.Segments))
	}
	var segID string
	for id := range m.Segments {
		segID = id
	}
	side, err := reencryptSideOf(m, segID, dev.sys)
	if err != nil {
		return err
	}
	// Size the data before the first write, so a device the run could not
	// cover leaves the volume untouched rather than stuck in reencryption.
	size, err := reencryptDataSize(dev.file, m.Segments[segID], side.offset)
	if err != nil {
		return err
	}
	final := side
	if p.SectorSize > side.sectorSize {
		final.sectorBytes = uint64(p.SectorSize) // #nosec G115 -- above side.sectorSize, which reencryptSideOf holds to at least 512
	}
	if err := reencryptHoldsData(reencryptAlignedSize(size, side, final)); err != nil {
		return err
	}
	oldDigestID := ""
	for _, id := range sortedDigestIDs(m.Digests) {
		d := m.Digests[id]
		if d == nil || !slices.Contains(d.Segments, segID) {
			continue
		}
		if _, matched := evaluateDigest(newKey, d, dev.sys.fipsMode); matched {
			return &errs.Error{Kind: ErrInvalidArgument, Detail: "the new volume key is the current one"}
		}
		if _, matched := evaluateDigest(oldKey, d, dev.sys.fipsMode); matched {
			oldDigestID = id
		}
	}
	if oldDigestID == "" {
		return &errs.Error{Kind: ErrWrongKey, Detail: "the old volume key does not match the digest of the data segment"}
	}
	if _, err := planKeyslotWipes(hdr, m, freedKeyslots(m, oldDigestID, ""), ""); err != nil {
		return err
	}
	hashAlgo := m.Digests[oldDigestID].Hash

	// LUKS2_digest_create for the new key, bound to no segment.
	kdf, value, err := createDigest(newKey, hashAlgo, dev.sys)
	if err != nil {
		return err
	}
	newID := freeDigestID(m)
	newDigest := digestFromKDF(kdf, value)
	m.Digests[newID] = newDigest
	// One new-key keyslot per old one, with its KDF and priority, as
	// cryptsetup's reencrypt init does (src/utils_reencrypt.c
	// init_passphrase/_add_new_keyslot via crypt_keyslot_add_by_key with
	// CRYPT_VOLUME_KEY_NO_SEGMENT). Token assignments follow their keyslot.
	// The slots are staged, not committed one by one: the init header below
	// names them together with the reencryption record, so an interruption
	// before it leaves the volume as it was, with no keyslot of a key no
	// segment uses.
	var staged []string
	unstage := func(cause error) error {
		var werr error
		for _, id := range staged {
			werr = errors.Join(werr, unstageKeyslot(ctx, dev, hdr, m, id))
		}
		delete(m.Digests, newID)
		if werr != nil {
			return &errs.Error{Kind: errs.KindOf(werr, errs.ErrIO), Detail: "the staged new-key keyslots could not all be wiped; their areas are named by no keyslot",
				Err: errors.Join(cause, werr)}
		}
		return cause
	}
	for _, rb := range rebind {
		old := m.Keyslots[rb.slot]
		if old == nil {
			return unstage(&errs.Error{Kind: ErrInvalidArgument, Detail: fmt.Sprintf("keyslot %s does not exist", rb.slot)})
		}
		slot, err := stageKeyslotWithMasterKey(ctx, dev, hdr, m, newKey, rb.pass, rebindKeyOptions(old.KDF), callerSuppliedCredential, old.Priority)
		if err != nil {
			return unstage(err)
		}
		newSlot := strconv.Itoa(slot)
		staged = append(staged, newSlot)
		for _, tok := range m.Tokens {
			if tok != nil && slices.Contains(tok.Keyslots, rb.slot) && !slices.Contains(tok.Keyslots, newSlot) {
				tok.Keyslots = append(tok.Keyslots, newSlot)
			}
		}
	}

	// header.ReencryptInit adds the new digest itself, so it is handed over
	// as a parameter rather than left in the table.
	verID := freeDigestID(m)
	delete(m.Digests, newID)
	p.NewDigestID, p.NewDigest = newID, newDigest
	p.VerificationDigestID = verID
	p.VerificationDigest = &header.Digest{Type: "pbkdf2", Keyslots: []string{}, Segments: []string{}, Hash: hashAlgo}
	out, err := header.ReencryptInit(m, p)
	m.Digests[newID] = newDigest
	if err != nil {
		return unstage(err)
	}

	// LUKS2_keyslot_reencrypt_digest_create over the init metadata.
	state, _, err := out.ReencryptState()
	if err != nil {
		return unstage(err)
	}
	data, err := reencryptVerificationData(out, state, oldKey, newKey)
	if err != nil {
		return unstage(err)
	}
	defer custody.Release(data)
	vkdf, vvalue, err := createDigest(data, hashAlgo, dev.sys)
	if err != nil {
		return unstage(err)
	}
	vd := out.Digests[verID]
	vd.Type, vd.Hash, vd.Iterations, vd.Salt, vd.Digest = vkdf.Type, vkdf.Hash, *vkdf.Iterations, vkdf.Salt, vvalue

	// Every checkpoint the run will write must fit the header before the
	// init header commits the run.
	r, err := newReencryptRunner(dev, hdr, out, oldKey, newKey, reencryptRunOptions{})
	if err != nil {
		return unstage(err)
	}
	if err := reencryptChecksumGeometry(r.resilience, r.block, r.dataSize); err != nil {
		return unstage(err)
	}
	if err := r.checkCheckpointFits(0); err != nil {
		return unstage(err)
	}

	return writeReencryptHeader(context.WithoutCancel(ctx), dev, hdr, out, "write the reencryption init header")
}

// reencryptRunner is one run over the data: reencrypt_load and the state
// reencrypt_step carries between hot zones.
type reencryptRunner struct {
	dev            *keyslotDevice
	hdr            *header.BinaryHeader
	m              *header.Metadata
	state          *header.ReencryptState
	oldKey, newKey enclave.ByteAccess
	old, new       reencryptSide
	areaOffset     int64
	sum            func() hash.Hash
	hashSize       uint64
	block          uint64
	zone           uint64
	resilience     string
	areaSize       uint64
	dataSize       uint64
	// live is the active mapping of an online run; nil offline.
	live reencryptlive.Mapping
	// touched records that a data write was issued since the last
	// suspend: the mapping's old table no longer maps the zone right.
	touched bool
	// resume marks the recovery of an interrupted run (reencryptRunOptions).
	resume bool
	// maxHotzone is the caller's hot zone cap (reencryptRunOptions).
	maxHotzone uint64
}

// zoneLength is reencrypt_length: for checksum one hash per checksum block
// fits the area; for journal the area holds the whole zone; for none the
// zone is the maximum hot zone. Each is capped at
// LUKS2_REENCRYPT_MAX_HOTZONE_LENGTH and the caller's maximum, and aligned
// to reencrypt_get_alignment. It sets the checksum block of a run that has
// none to that alignment.
func (r *reencryptRunner) zoneLength() (uint64, error) {
	alignment := max(r.old.sectorBytes, r.new.sectorBytes)
	var zone uint64
	switch r.resilience {
	case header.ReencryptResilienceChecksum:
		alignment = max(alignment, r.block)
		zone = r.areaSize / r.hashSize * r.block
	case header.ReencryptResilienceJournal:
		zone = r.areaSize
	default:
		zone = reencryptNoneHotzoneLength
	}
	if r.block == 0 {
		r.block = alignment
	}
	zone = min(zone, reencryptMaxHotzoneLength)
	if r.maxHotzone != 0 {
		zone = min(zone, r.maxHotzone)
	}
	zone -= zone % alignment
	if zone == 0 {
		return 0, &errs.Error{Kind: ErrInvalidHeader, Detail: "the reencrypt keyslot area is too small for one hot zone block"}
	}
	return zone, nil
}

// reencryptRun runs, or resumes, the rewrite the header records: it checks
// the verification digest against both keys, recovers a hot zone left by a
// crash, rewrites the rest hot zone by hot zone and writes the final header.
// ctx is checked between hot zones; a canceled run returns ctx.Err() with the
// header at the last checkpoint, and resumes from it. The caller holds the
// device lock.
func reencryptRun(ctx context.Context, dev *keyslotDevice, oldKey, newKey enclave.ByteAccess, opts reencryptRunOptions) (runErr error) {
	live := opts.live
	// The driver holds the mapping open for the run, so its device number
	// cannot pass to another mapping; released however the run ends.
	defer func() {
		if live == nil {
			return
		}
		if cerr := live.Close(); cerr != nil {
			runErr = errors.Join(runErr, &errs.Error{Kind: errs.KindOf(cerr, errs.ErrIO), Detail: "release the mapping", Err: cerr})
		}
	}()
	r, err := loadReencryptRunner(dev, oldKey, newKey, opts)
	if err != nil {
		return err
	}
	// What finish overwrites is checked before the first write.
	if _, err := planKeyslotWipes(r.hdr, r.m, freedKeyslots(r.m, r.state.OldDigest, r.state.KeyslotID), r.state.KeyslotID); err != nil {
		return err
	}
	prog, err := r.state.Progress(r.m)
	if err != nil {
		return err
	}
	offset := prog.Done.Offset + prog.Done.Length
	if prog.Done.Offset != 0 {
		return &errs.Error{Kind: ErrInvalidHeader, Detail: "a forward reencryption whose done part does not start at 0"}
	}
	if !prog.InHotzone && prog.Done.Dynamic {
		// A dynamic done range runs to the end of the device and reports
		// length 0: all the data is already under the new key, and only the
		// finalization is left.
		offset = r.dataSize
	}
	if prog.Complete && !prog.Done.Dynamic && offset != r.dataSize {
		// A finite completed extent keeps its recorded length: one shorter
		// than the mapping would put the rest under the new key unwritten.
		return &errs.Error{Kind: ErrInvalidHeader, Detail: fmt.Sprintf(
			"a completed reencryption of %d bytes on %d bytes of data", offset, r.dataSize)}
	}
	// The recorded progress is checked before any table goes live: a
	// mapping reloaded with a prefix the device does not hold would serve
	// old-key sectors through the new key.
	if err := r.checkProgress(prog, offset); err != nil {
		return err
	}
	end, untouched := offset, false
	if prog.InHotzone {
		// A hot zone the run cannot recover is refused here, with the
		// mapping, both header copies and the data as they were.
		_, state, err := r.resolveZone(prog.Hotzone)
		if err != nil {
			return err
		}
		// A zone the crash left wholly old is given up: the run goes back
		// to the boundary before it and writes it again under journal.
		if untouched = state == zoneUntouched; !untouched {
			end = prog.Hotzone.Offset + prog.Hotzone.Length
		}
	}
	// The largest checkpoint the run can write must fit the header before
	// any mapping is suspended: one that does not would strand it. That
	// includes the checkpoints of a run that has to leave checksum.
	journal, err := r.planWrites(prog.InHotzone, end)
	if err != nil {
		return err
	}
	r.resume = opts.resume
	if live == nil && opts.mapping != "" {
		if live, err = r.openLive(ctx, opts.mapping, offset); err != nil {
			return err
		}
	}
	if live != nil {
		r.live = live
	}
	if r.live != nil && opts.live == nil {
		// A fresh rotation checked this before it wrote the init header; a
		// resumed one may run on a kernel that cannot serve the destination.
		if err := r.live.CheckDestination(ctx); err != nil {
			return err
		}
	}
	if r.live == nil {
		// Every read-only check has passed: only now may a stale copy be
		// repaired from the verified one.
		if err := r.repairCopies(); err != nil {
			return err
		}
	}
	if prog.InHotzone || r.live != nil {
		// An online resume also reloads the mapping here: after a crash of
		// this process it may still be suspended, or carry a table older
		// than the header's progress.
		zctx := context.WithoutCancel(ctx)
		err := r.suspended(zctx, offset, end, prog.InHotzone, func() error {
			if r.live != nil {
				// Suspending is the last step that can refuse the mapping.
				if err := r.repairCopies(); err != nil {
					return err
				}
			}
			if !prog.InHotzone {
				return nil
			}
			if err := r.recoverZone(zctx, prog.Hotzone, untouched); err != nil {
				return err
			}
			if untouched {
				// Until this is durable the header names the zone's
				// checksums, which a write let through would break: a
				// failure keeps an online mapping suspended.
				return r.checkpoint(zctx, end, 0, "return to the boundary before the hot zone")
			}
			return r.checkpoint(zctx, end, 0, "write the post-zone header")
		})
		if err != nil {
			return err
		}
		offset = end
	}
	if journal != nil {
		// The zones still to write get a write protection the device
		// can honor, before the first of them.
		if err := r.switchTo(context.WithoutCancel(ctx), journal); err != nil {
			return err
		}
	}
	for offset < r.dataSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		length := min(r.zone, r.dataSize-offset)
		zctx := context.WithoutCancel(ctx)
		if err := r.suspended(zctx, offset, offset+length, false, func() error {
			return r.step(zctx, offset, length)
		}); err != nil {
			return err
		}
		offset += length
		if opts.progress != nil {
			opts.progress(ReencryptProgress{Done: offset, Total: r.dataSize})
		}
	}
	return r.finish(context.WithoutCancel(ctx))
}

// suspended runs fn, which rewrites the data from before to after, with an
// online run's mapping suspended, and on success reloads the mapping with
// the first after bytes under the new key and resumes it. Offline it only
// runs fn.
//
// A failure before any data write reloads the table for before, which
// still maps the volume as it is on the medium. A failure after one leaves
// the mapping suspended: neither table maps a half-written zone right, so
// I/O waits until ResumeReencrypt recovers the zone and reloads it. dirty
// says the zone is half-written from the start (a recovery).
func (r *reencryptRunner) suspended(ctx context.Context, before, after uint64, dirty bool, fn func() error) error {
	if r.live == nil {
		return fn()
	}
	if err := r.live.Suspend(ctx); err != nil {
		return &errs.Error{Kind: errs.KindOf(err, ErrIO), Detail: "suspend the mapping for the hot zone", Err: err}
	}
	r.touched = dirty
	// dm-crypt wrote the zone past this file's page cache while it ran.
	err := reencryptFromMedium(r.dev)
	if err == nil {
		err = fn()
	}
	if err != nil {
		if r.touched {
			return &errs.Error{Kind: errs.KindOf(err, ErrIO),
				Detail: "the mapping is left suspended: the hot zone was written in part, and ResumeReencrypt with the mapping recovers it", Err: err}
		}
		return errors.Join(err, r.reload(ctx, before))
	}
	return r.reload(ctx, after)
}

// reload loads the mapping's table for done bytes under the new key and
// resumes it. When that fails and no data was written since the suspend, the
// table the mapping had still maps the volume as it is on the medium, so the
// mapping is resumed on it; only a mapping the driver cannot give back, or
// one over rewritten data, stays suspended.
func (r *reencryptRunner) reload(ctx context.Context, done uint64) error {
	if err := r.live.Reload(ctx, done); err != nil {
		if !r.touched {
			rerr := r.live.Restore(ctx)
			if rerr == nil {
				return &errs.Error{Kind: errs.KindOf(err, ErrIO),
					Detail: "reload the mapping before the hot zone; no data was written, and the mapping runs again on the table it had", Err: err}
			}
			err = errors.Join(err, rerr)
		}
		return &errs.Error{Kind: errs.KindOf(err, ErrIO),
			Detail: "reload the mapping after the hot zone; it is left suspended, and ResumeReencrypt with the mapping reloads it", Err: err}
	}
	return nil
}

// openLive opens the volume's active mapping name for the run.
func (r *reencryptRunner) openLive(ctx context.Context, name string, done uint64) (reencryptlive.Mapping, error) {
	return openLiveMapping(ctx, r.dev, r.hdr, r.m, name, liveMappingParams{
		prevID: r.state.BackupPrevious, finalID: r.state.BackupFinal, oldKey: r.oldKey, newKey: r.newKey,
		offset: r.new.offset, length: r.dataSize, done: done, resume: r.resume})
}

// liveMappingParams is what openLiveMapping maps: the segments of m under
// the old and the new key, and their one extent.
type liveMappingParams struct {
	prevID, finalID string
	oldKey, newKey  enclave.ByteAccess
	offset, length  uint64
	done            uint64
	resume          bool
}

// openLiveMapping opens the volume's active mapping name for an online run,
// describing the data segment under the old and the new key.
func openLiveMapping(ctx context.Context, dev *keyslotDevice, hdr *header.BinaryHeader, meta *header.Metadata, name string, p liveMappingParams) (reencryptlive.Mapping, error) {
	devNo, err := dev.sys.blockDeviceOf(dev.file)
	if err != nil {
		return nil, &errs.Error{Kind: errs.KindOf(err, ErrInvalidArgument), Detail: "online reencryption needs a block device", Err: err}
	}
	major, minor := decodeDevNo(devNo)
	side := func(id string, key enclave.ByteAccess) (reencryptlive.Side, []string, error) {
		params, err := header.CryptTableParams(meta, id, meta.Segments[id])
		if err != nil {
			return reencryptlive.Side{}, nil, err
		}
		return reencryptlive.Side{Cipher: params.Encryption, IVTweak: params.IVTweak, SectorSize: params.SectorSize, Key: key}, params.Flags, nil
	}
	oldSide, flags, err := side(p.prevID, p.oldKey)
	if err != nil {
		return nil, err
	}
	newSide, _, err := side(p.finalID, p.newKey)
	if err != nil {
		return nil, err
	}
	layout := reencryptlive.Layout{
		Major: major, Minor: minor,
		Offset: p.offset,
		Length: p.length,
		Flags:  flags,
		Old:    oldSide,
		New:    newSide,
		Resume: p.resume,
		Done:   p.done,
	}
	m, err := reencryptlive.Open(ctx, name, trimmedField(hdr.UUID[:]), layout)
	if errors.Is(err, reencryptlive.ErrNoDriver) {
		return nil, reencryptUnsupported("online reencryption without pkg/dmcrypt linked in")
	}
	if err != nil {
		return nil, err
	}
	return m, nil
}

// openPlannedMapping opens, and so pins, the volume's active mapping for a
// rotation whose header is still to be written, and checks that the kernel
// accepts the destination table. planned is the metadata of
// reencryptPlannedSegments, whose segments the init header will record.
func openPlannedMapping(ctx context.Context, dev *keyslotDevice, hdr *header.BinaryHeader, planned *header.Metadata, name, prevID string, oldKey, newKey enclave.ByteAccess) (reencryptlive.Mapping, error) {
	prev, err := reencryptSideOf(planned, prevID, dev.sys)
	if err != nil {
		return nil, err
	}
	final, err := reencryptSideOf(planned, reencryptPlannedID, dev.sys)
	if err != nil {
		return nil, err
	}
	size, err := reencryptDataSize(dev.file, planned.Segments[reencryptPlannedID], final.offset)
	if err != nil {
		return nil, err
	}
	length := reencryptAlignedSize(size, prev, final)
	if err := reencryptHoldsData(length); err != nil {
		return nil, err
	}
	live, err := openLiveMapping(ctx, dev, hdr, planned, name, liveMappingParams{prevID: prevID, finalID: reencryptPlannedID,
		oldKey: oldKey, newKey: newKey, offset: final.offset, length: length})
	if err != nil {
		return nil, err
	}
	// The kernel first sets the new cipher up when a table with it is
	// loaded: done now, and not after the first zone is rewritten.
	if err := live.CheckDestination(ctx); err != nil {
		return nil, errors.Join(err, live.Close())
	}
	return live, nil
}

// reencryptPlannedID names the destination segment in the metadata of
// reencryptPlannedSegments; no segment of a header has an id like it.
const reencryptPlannedID = "destination"

// reencryptPlannedSegments is m with the segment a rotation of segID to
// cipher will record as backup-final, so the mapping can be checked and
// opened for the run before a header names that segment. m is unchanged.
func reencryptPlannedSegments(m *header.Metadata, segID, cipher string) *header.Metadata {
	final := *m.Segments[segID]
	final.Encryption = cipher
	planned := *m
	planned.Segments = map[string]*header.Segment{segID: m.Segments[segID], reencryptPlannedID: &final}
	return &planned
}

// liveTargetParams is what checkLiveTarget checks the mapping against.
type liveTargetParams struct {
	// prevID and finalID are the segments under the old and the new key.
	prevID, finalID string
	resilience      string
	mapping         string
	// oldKeySize and newKeySize are the volume keys' lengths in bytes.
	oldKeySize, newKeySize int
	// resume marks the recovery of an interrupted run, the only check that
	// accepts a suspended mapping.
	resume bool
}

// checkLiveTarget runs the online rotation's mapping checks (the mapping
// is the volume's, maps only this device over the rotated length and is its
// sole holder) before Reencrypt or ResumeReencrypt writes the header. An
// online run claims no device exclusively, so a mistyped mapping name,
// another volume's mapping or a missing driver must be refused while the
// header is still as it was. The target length is the one openLive maps.
func checkLiveTarget(ctx context.Context, dev *keyslotDevice, hdr *header.BinaryHeader, m *header.Metadata, t liveTargetParams) error {
	prevID, finalID, resilience, name, resume := t.prevID, t.finalID, t.resilience, t.mapping, t.resume
	if resilience == header.ReencryptResilienceNone {
		// With none no hot-zone record is written before the zone is
		// overwritten, so a crash inside the zone of a mounted volume
		// cannot be recovered without data loss.
		return reencryptUnsupported("online reencryption with resilience none; use checksum or journal")
	}
	prev, err := reencryptSideOf(m, prevID, dev.sys)
	if err != nil {
		return err
	}
	final, err := reencryptSideOf(m, finalID, dev.sys)
	if err != nil {
		return err
	}
	size, err := reencryptDataSize(dev.file, m.Segments[finalID], final.offset)
	if err != nil {
		return err
	}
	if seg := m.Segments[prevID]; seg.Size != "dynamic" {
		// The run's backup-final segment is dynamic (to the end of the
		// device), so a fixed segment shorter than the rest of the device
		// would map a different length after the header changes.
		dynamic := *seg
		dynamic.Size = "dynamic"
		rest, err := reencryptDataSize(dev.file, &dynamic, prev.offset)
		if err != nil {
			return err
		}
		if reencryptAlignedSize(rest, prev, final) != reencryptAlignedSize(size, prev, final) {
			return reencryptUnsupported("online reencryption of a fixed-length segment shorter than the device")
		}
	}
	devNo, err := dev.sys.blockDeviceOf(dev.file)
	if err != nil {
		return &errs.Error{Kind: errs.KindOf(err, ErrInvalidArgument), Detail: "online reencryption needs a block device", Err: err}
	}
	major, minor := decodeDevNo(devNo)
	crypt := func(id string) (reencryptlive.Crypt, []string, error) {
		params, err := header.CryptTableParams(m, id, m.Segments[id])
		if err != nil {
			return reencryptlive.Crypt{}, nil, err
		}
		return reencryptlive.Crypt{Cipher: params.Encryption, IVTweak: params.IVTweak, SectorSize: params.SectorSize}, params.Flags, nil
	}
	oldCrypt, flags, err := crypt(prevID)
	if err != nil {
		return err
	}
	newCrypt, _, err := crypt(finalID)
	if err != nil {
		return err
	}
	oldCrypt.KeySize, newCrypt.KeySize = t.oldKeySize, t.newKeySize
	err = reencryptlive.Check(ctx, name, trimmedField(hdr.UUID[:]), reencryptlive.Target{
		Major: major, Minor: minor, Offset: final.offset, Length: reencryptAlignedSize(size, prev, final),
		Old: oldCrypt, New: newCrypt, Flags: flags, Resume: resume})
	if errors.Is(err, reencryptlive.ErrNoDriver) {
		return reencryptUnsupported("online reencryption without pkg/dmcrypt linked in")
	}
	return err
}

// reencryptAlignedSize is the length of a size-byte data segment the run
// rewrites and the mapping maps: whole encryption sectors of both sides. A
// trailing partial sector is never mapped by dm-crypt, so it is not data.
func reencryptAlignedSize(size uint64, old, new reencryptSide) uint64 {
	align := max(old.sectorBytes, new.sectorBytes)
	if align == 0 {
		return size
	}
	return size - size%align
}

// reencryptHoldsData refuses a run over no whole encryption sector: it has no
// zone to write and no checkpoint that ends it, so a header that names it
// would stay in reencryption.
func reencryptHoldsData(aligned uint64) error {
	if aligned == 0 {
		return &errs.Error{Kind: ErrInvalidHeader, Detail: "the data segment is shorter than one encryption sector; there is nothing to re-encrypt"}
	}
	return nil
}

// reencryptChecksumGeometry refuses checksum zones over data that ends
// inside a checksum block: the last zone would end off the block grid, which
// its checkpoint and every recovery of it refuse. A fresh run is refused; an
// imported one goes on under journal (planWrites).
func reencryptChecksumGeometry(resilience string, block, dataSize uint64) error {
	if resilience != header.ReencryptResilienceChecksum {
		return nil
	}
	if block == 0 || dataSize%block != 0 {
		return reencryptUnsupported("checksum resilience over %d-byte blocks on %d bytes of data that end inside a block", block, dataSize)
	}
	return nil
}

// noAtomicWriteUnit is the atomic write unit of the run's write path: none.
// The hot zone is written through the page cache with an ordinary write, and
// neither the logical sector size (BLKSSZGET) nor the page size is a
// power-loss atomicity guarantee for it. So a fresh checksum run is never
// started on it, one another tool started goes on under journal, and one that
// stopped inside a hot zone it still has to write is refused. Tests model a
// device with a guaranteed unit through volumeSys.atomicWriteUnit.
func noAtomicWriteUnit(*os.File) (uint64, error) { return 0, nil }

// reencryptChecksumBlockAtomic refuses checksum resilience over a block the
// device does not write atomically. Recovery confirms a torn checksum block
// only where it tore at encryption-sector boundaries (recoverChecksumBlock);
// a sector torn inside matches no mix of old and new and leaves the volume
// stuck in reencryption.
func reencryptChecksumBlockAtomic(dev *keyslotDevice, block uint64) error {
	unit, err := dev.sys.atomicWriteUnit(dev.file)
	if err != nil {
		return &errs.Error{Kind: errs.KindOf(err, ErrIO), Detail: "read the device's atomic write unit", Err: err}
	}
	if unit == 0 {
		return reencryptUnsupported("checksum resilience: the write path guarantees no atomic write unit, so a crash can tear an encryption sector the checksum cannot restore; use journal resilience")
	}
	if block == 0 || block > unit {
		return reencryptUnsupported("checksum resilience over %d-byte blocks on a device that writes %d bytes atomically: a crash can tear a block", block, unit)
	}
	return nil
}

func loadReencryptRunner(dev *keyslotDevice, oldKey, newKey enclave.ByteAccess, opts reencryptRunOptions) (*reencryptRunner, error) {
	hdr, m, err := dev.readHeader()
	if err != nil {
		return nil, err
	}
	return newReencryptRunner(dev, hdr, m, oldKey, newKey, opts)
}

// newReencryptRunner is loadReencryptRunner for a header already read, or
// about to be written (the init header, checked before it commits).
func newReencryptRunner(dev *keyslotDevice, hdr *header.BinaryHeader, m *header.Metadata, oldKey, newKey enclave.ByteAccess, opts reencryptRunOptions) (*reencryptRunner, error) {
	state, in, err := m.ReencryptState()
	if err != nil {
		return nil, err
	}
	if !in {
		return nil, &errs.Error{Kind: ErrInvalidArgument, Detail: "the volume is not in reencryption"}
	}
	// Refused before the run writes a checksum, a journal or a zone: only
	// the run's own reencryption requirement is one this writer may carry.
	if err := m.CheckRequirementsImplementedInReencryption(); err != nil {
		return nil, err
	}
	final := m.Segments[state.BackupFinal]
	if final == nil {
		return nil, &errs.Error{Kind: ErrInvalidHeader, Detail: "the backup-final segment is missing"}
	}
	if err := checkReencryptSupported(state.Keyslot, final.Encryption); err != nil {
		return nil, err
	}
	r := &reencryptRunner{dev: dev, hdr: hdr, m: m, state: state, oldKey: oldKey, newKey: newKey,
		block: uint64(state.Keyslot.SectorSize)}
	if r.old, err = reencryptSideOf(m, state.BackupPrevious, dev.sys); err != nil {
		return nil, err
	}
	if r.new, err = reencryptSideOf(m, state.BackupFinal, dev.sys); err != nil {
		return nil, err
	}
	if r.old.offset != r.new.offset {
		return nil, reencryptUnsupported("a reencryption that moves the data")
	}
	if err := reencryptDigestVerify(m, state, oldKey, newKey, dev.sys); err != nil {
		return nil, err
	}
	r.resilience = state.Keyslot.Resilience
	if r.resilience == header.ReencryptResilienceChecksum {
		if r.sum, err = reencryptChecksumHash(state.Keyslot.Hash); err != nil {
			return nil, err
		}
		hashSize := r.sum().Size()
		if hashSize <= 0 {
			return nil, reencryptUnsupported("checksum hash %q has no digest size", state.Keyslot.Hash)
		}
		r.hashSize = uint64(hashSize)
	}

	area := m.Keyslots[state.KeyslotID].Area
	if r.areaOffset, err = parseSize(area.Offset); err != nil || r.areaOffset < 0 {
		return nil, &errs.Error{Kind: ErrInvalidHeader, Detail: "reencrypt keyslot area offset", Err: err}
	}
	if r.areaSize, err = strconv.ParseUint(area.Size, 10, 64); err != nil {
		return nil, &errs.Error{Kind: ErrInvalidHeader, Detail: "reencrypt keyslot area size", Err: err}
	}
	if r.dataSize, err = reencryptDataSize(dev.file, final, r.new.offset); err != nil {
		return nil, err
	}
	// One length for the mapping, the checksums, the progress and every
	// checkpoint: whole encryption sectors of both sides.
	r.dataSize = reencryptAlignedSize(r.dataSize, r.old, r.new)
	if err := reencryptHoldsData(r.dataSize); err != nil {
		return nil, err
	}

	r.maxHotzone = opts.maxHotzone
	zone, err := r.zoneLength()
	if err != nil {
		return nil, err
	}
	r.zone = zone
	return r, nil
}

// checksums hashes buf block by block, as reencrypt_hotzone_protect_final
// does for checksum resilience.
func (r *reencryptRunner) checksums(buf []byte) []byte {
	var out []byte
	for at := uint64(0); at < uint64(len(buf)); at += r.block {
		h := r.sum()
		h.Write(buf[at:min(at+r.block, uint64(len(buf)))])
		out = h.Sum(out)
	}
	return out
}

// checkpoint commits the table at offset/length and carries the run on it.
func (r *reencryptRunner) checkpoint(ctx context.Context, offset, length uint64, op string) error {
	return r.commit(ctx, offset, length, op, false)
}

// commit is checkpoint, with hot marking the write a hot-zone header: the
// checkpoint is encoded first, and only a checkpoint that encodes marks the
// zone touched before its write. A checkpoint the header cannot hold fails
// with nothing written, so an online mapping is reloaded as it was rather
// than left suspended over a zone no header names.
func (r *reencryptRunner) commit(ctx context.Context, offset, length uint64, op string, hot bool) error {
	m, err := header.ReencryptCheckpoint(r.m, r.state, offset, length, r.dataSize)
	if err != nil {
		return err
	}
	jsonData, area, err := encodeReencryptHeader(r.hdr, m)
	if err != nil {
		return err
	}
	if hot {
		// The hot-zone header may be durable even when its write reports
		// a failure: from here a failure keeps an online mapping
		// suspended, since writes let through now would be undone by the
		// recovery.
		r.touched = true
	}
	if err := writeEncodedReencryptHeader(ctx, r.dev, r.hdr, jsonData, area, op); err != nil {
		return err
	}
	state, _, err := m.ReencryptState()
	if err != nil {
		return err
	}
	r.m, r.state = m, state
	return nil
}

// alignment is reencrypt_get_alignment: the larger encryption sector, or
// the checksum block when it is larger still.
func (r *reencryptRunner) alignment() uint64 {
	return max(r.old.sectorBytes, r.new.sectorBytes, r.block)
}

// checkCheckpointFits encodes the largest checkpoint the run writes past
// done, a hot zone between a new-key and an old-key segment with every number
// at its widest, and refuses a run whose header JSON area cannot hold it. It
// runs before the init header commits a run and before a resume suspends a
// mapping: a checkpoint that fails to encode mid-run would leave the run
// stuck at a zone it can never commit.
func (r *reencryptRunner) checkCheckpointFits(done uint64) error {
	a := r.alignment()
	// The largest checkpoint has three segments (done, hot, rest): a zone
	// in the middle of what is left, past the data already done.
	offset := max(done, r.dataSize/2)
	offset -= offset % a
	if offset < done {
		offset += a
	}
	if offset >= r.dataSize {
		// Only the finalization is left, which drops the run's keyslot.
		return nil
	}
	length := min(r.zone, (r.dataSize-offset)/2)
	length -= length % a
	switch {
	case length != 0:
	case offset == 0:
		// Too little data for three segments: a first zone and the rest.
		length = min(r.zone, r.dataSize)
	default:
		// Too little left for three segments: the last zone.
		length = r.dataSize - offset
	}
	m, err := header.ReencryptCheckpoint(r.m, r.state, offset, length, r.dataSize)
	if err != nil {
		return err
	}
	_, _, err = encodeReencryptHeader(r.hdr, m)
	if err == nil {
		// That is one checkpoint; the run's other ones differ from it in
		// the digits of their numbers alone.
		_, _, err = header.EncodeMetadataIgnoringRequirements(r.hdr, r.widestCheckpoint(m))
		err = reclassifyMetadataTooLarge(err)
	}
	if err != nil {
		return &errs.Error{Kind: errs.KindOf(err, ErrInvalidHeader),
			Detail: "a checkpoint of the run does not fit the header's JSON area; the volume is left as it is", Err: err}
	}
	return nil
}

// widestCheckpoint is checkpoint m with each number of its run segments as
// wide as any checkpoint of the run writes it: the offset and the IV of the
// data's end, and the longer of the data's length and "dynamic". It only
// measures; it is never written.
func (r *reencryptRunner) widestCheckpoint(m *header.Metadata) *header.Metadata {
	wider := func(v string, limit uint64) string {
		if w := strconv.FormatUint(limit, 10); len(w) > len(v) {
			return w
		}
		return v
	}
	tweak := max(r.old.ivTweak, r.new.ivTweak)
	if units := r.dataSize / reencryptIVUnit; tweak > math.MaxUint64-units {
		tweak = math.MaxUint64
	} else {
		tweak += units
	}
	wide := map[string]*header.Segment{}
	for id, seg := range m.Segments {
		if seg == nil || segmentIsBackup(m, id) {
			continue
		}
		c := *seg
		c.Offset = wider(c.Offset, r.new.offset+r.dataSize)
		c.IVTweak = wider(c.IVTweak, tweak)
		c.Size = wider(wider(c.Size, r.dataSize), 1_000_000) // as wide as "dynamic"
		wide[id] = &c
	}
	out := *m
	out.Segments = maps.Clone(m.Segments)
	maps.Copy(out.Segments, wide)
	return &out
}

// repairCopies repairs a stale header copy from the verified one. It runs
// only once the state's digest and its recorded progress are checked, so a
// copy the run would refuse never overwrites the other one.
func (r *reencryptRunner) repairCopies() error {
	vhdr, _, err := r.dev.repairVerifiedReencryptHeader()
	if err != nil {
		return err
	}
	if vhdr.SequenceID != r.hdr.SequenceID {
		return &errs.Error{Kind: ErrInvalidHeader, Detail: "the header changed while the reencryption state was verified"}
	}
	r.hdr = vhdr
	return nil
}

// checksumWritesRecoverable reports, as an error that says why, that a crash
// during a write of checksum zones could leave a block recovery cannot
// confirm. An encryption sector torn inside is neither old nor new ciphertext
// and the checksum holds no copy of it, so the device must write each sector
// whole. A checksum block torn between sectors is resolved by trying each mix
// of old and new, up to reencryptMaxTornUnits sectors; a larger block must be
// written whole.
func (r *reencryptRunner) checksumWritesRecoverable() error {
	sector := max(r.old.sectorBytes, r.new.sectorBytes)
	if err := reencryptChecksumBlockAtomic(r.dev, sector); err != nil {
		return err
	}
	if sector != 0 && r.block/sector > reencryptMaxTornUnits {
		return reencryptChecksumBlockAtomic(r.dev, r.block)
	}
	return nil
}

// planWrites checks, writing nothing, that the header holds every checkpoint
// still to come once the data up to done is under the new key, inHotzone
// telling that the recorded hot zone is recovered, or given up, first. It returns the
// runner of the rest of the run when that has to leave checksum resilience
// for journal, and nil when the run goes on as it is.
//
// A run leaves checksum where a crash during its zone writes could not be
// recovered (checksumWritesRecoverable): a journal zone is restored from the
// old ciphertext the area holds. It also does where the data ends inside a
// checksum block, which no checksum zone can cover. The reencrypt keyslot is
// rewritten as cryptsetup's resilience change on resume does, with a new
// verification digest over it.
func (r *reencryptRunner) planWrites(inHotzone bool, done uint64) (*reencryptRunner, error) {
	at := *r
	if inHotzone {
		// The checkpoint that follows the recovery.
		m, err := header.ReencryptCheckpoint(r.m, r.state, done, 0, r.dataSize)
		if err != nil {
			return nil, err
		}
		if _, _, err := encodeReencryptHeader(r.hdr, m); err != nil {
			return nil, err
		}
		if done >= r.dataSize {
			return nil, nil
		}
		if at.state, _, err = m.ReencryptState(); err != nil {
			return nil, err
		}
		at.m = m
	}
	if done >= r.dataSize {
		return nil, nil
	}
	if r.resilience != header.ReencryptResilienceChecksum ||
		(r.checksumWritesRecoverable() == nil && reencryptChecksumGeometry(r.resilience, r.block, r.dataSize) == nil) {
		return nil, at.checkCheckpointFits(done)
	}
	m, err := header.ReencryptWithResilience(at.m, at.state, header.ReencryptResilienceJournal)
	if err != nil {
		return nil, err
	}
	state, _, err := m.ReencryptState()
	if err != nil {
		return nil, err
	}
	data, err := reencryptVerificationData(m, state, r.oldKey, r.newKey)
	if err != nil {
		return nil, err
	}
	defer custody.Release(data)
	vd := m.Digests[state.VerificationDigest]
	kdf, value, err := createDigest(data, vd.Hash, r.dev.sys)
	if err != nil {
		return nil, err
	}
	vd.Type, vd.Hash, vd.Iterations, vd.Salt, vd.Digest = kdf.Type, kdf.Hash, *kdf.Iterations, kdf.Salt, value
	at.m, at.state = m, state
	at.resilience, at.sum, at.hashSize, at.block = header.ReencryptResilienceJournal, nil, 0, 0
	if at.zone, err = at.zoneLength(); err != nil {
		return nil, err
	}
	if err := at.checkCheckpointFits(done); err != nil {
		return nil, err
	}
	if _, _, err := encodeReencryptHeader(r.hdr, m); err != nil {
		return nil, err
	}
	return &at, nil
}

// switchTo commits the header planWrites planned and carries the run on
// under it. The run is at the checkpoint the plan was made for, with no hot
// zone; the data is left alone.
func (r *reencryptRunner) switchTo(ctx context.Context, plan *reencryptRunner) error {
	if err := writeReencryptHeader(ctx, r.dev, r.hdr, plan.m, "switch the reencryption to journal resilience"); err != nil {
		return err
	}
	r.m, r.state = plan.m, plan.state
	r.resilience, r.sum, r.hashSize, r.block, r.zone = plan.resilience, plan.sum, plan.hashSize, plan.block, plan.zone
	return nil
}

// checkProgress refuses recorded progress the run cannot hold to: a done
// prefix past the data or inside an encryption sector, or a hot zone that
// does not start where the done prefix ends or runs past the data. The
// verification digest does not cover these extents, so they are checked
// before any table goes live or any byte is written.
func (r *reencryptRunner) checkProgress(prog header.ReencryptProgress, offset uint64) error {
	align := max(r.old.sectorBytes, r.new.sectorBytes)
	if offset > r.dataSize || (align != 0 && offset%align != 0) {
		return &errs.Error{Kind: ErrInvalidHeader, Detail: fmt.Sprintf("a reencrypted prefix of %d bytes outside the %d bytes of data, or not whole sectors", offset, r.dataSize)}
	}
	if !prog.InHotzone {
		return nil
	}
	z := prog.Hotzone
	if z.Offset != offset || z.Length == 0 || z.Length > r.dataSize-offset {
		return &errs.Error{Kind: ErrInvalidHeader, Detail: fmt.Sprintf("a hot zone of %d bytes at %d that does not follow the %d-byte reencrypted prefix within the data", z.Length, z.Offset, offset)}
	}
	return nil
}

func (r *reencryptRunner) readData(offset, length uint64) ([]byte, error) {
	pos, err := reencryptFileOffset(r.old.offset + offset)
	if err != nil {
		return nil, err
	}
	if r.live != nil {
		// dm-crypt wrote the zone through its own path to the device: a
		// page of this file's cache that survived eviction could hold an
		// older copy, so a live zone is read with direct I/O, and a device
		// that cannot read past its cache fails before the zone is rewritten.
		if length > math.MaxInt {
			return nil, &errs.Error{Kind: ErrInvalidHeader, Detail: "a hot zone larger than one read"}
		}
		buf, err := r.dev.sys.readDeviceDirect(context.Background(), r.dev.mediumPath(), pos, int(length))
		if err != nil {
			return nil, &errs.Error{Kind: errs.KindOf(err, ErrIO), Detail: "failed to read the hot zone past the page cache", Err: err}
		}
		if uint64(len(buf)) != length {
			// A device that shrank since the run began returns the prefix it
			// still has: rewriting it would checkpoint bytes never rotated.
			return nil, &errs.Error{Kind: ErrIO, Detail: fmt.Sprintf("a short read of the hot zone past the page cache: %d of %d bytes", len(buf), length)}
		}
		return buf, nil
	}
	buf := make([]byte, length)
	if _, err := r.dev.reader().ReadAt(buf, pos); err != nil {
		return nil, &errs.Error{Kind: ErrIO, Detail: "failed to read the hot zone", Err: err}
	}
	return buf, nil
}

func (r *reencryptRunner) writeData(ctx context.Context, offset uint64, buf []byte, op string) error {
	if err := r.dev.sys.keyslotWriteStep(ctx, r.dev, op); err != nil {
		return err
	}
	pos, err := reencryptFileOffset(r.new.offset + offset)
	if err != nil {
		return err
	}
	r.touched = true
	if _, err := r.dev.file.WriteAt(buf, pos); err != nil {
		return &errs.Error{Kind: ErrIO, Detail: "failed to write the hot zone", Err: err}
	}
	if err := r.dev.sys.syncDevice(r.dev.file); err != nil {
		return &errs.Error{Kind: ErrIO, Detail: "failed to sync the hot zone", Err: err}
	}
	return nil
}

// step is reencrypt_step for checksum resilience: read the old ciphertext,
// store its checksums in the reencrypt keyslot area
// (reencrypt_hotzone_protect_final, LUKS2_keyslot_reencrypt_store), commit
// the hot table, decrypt with the old key, encrypt with the new, write, and
// commit the post-zone table (reencrypt_context_update).
func (r *reencryptRunner) step(ctx context.Context, offset, length uint64) error {
	buf, err := r.readData(offset, length)
	if err != nil {
		return err
	}
	// reencrypt_hotzone_protect_final: checksum stores one hash per block
	// of the old ciphertext, journal the old ciphertext itself, none
	// nothing. With none the hot zone is not committed either
	// (reencrypt_assign_segments with commit off), so a crash inside the
	// zone loses it, as cryptsetup documents.
	switch r.resilience {
	case header.ReencryptResilienceChecksum:
		sums := r.checksums(buf)
		if err := r.dev.writeArea(ctx, "store the hot zone checksums", r.areaOffset, sums, int64(len(sums))); err != nil {
			return err
		}
	case header.ReencryptResilienceJournal:
		if err := r.dev.writeArea(ctx, "store the hot zone journal", r.areaOffset, buf, int64(len(buf))); err != nil {
			return err
		}
	}
	if r.resilience != header.ReencryptResilienceNone {
		if err := r.commit(ctx, offset, length, "write the hot zone header", true); err != nil {
			return err
		}
	}
	if err := r.old.crypt(r.oldKey, buf, offset, true); err != nil {
		return err
	}
	if err := r.new.crypt(r.newKey, buf, offset, false); err != nil {
		return err
	}
	if err := r.writeData(ctx, offset, buf, "write the hot zone data"); err != nil {
		return err
	}
	return r.checkpoint(ctx, offset+length, 0, "write the post-zone header")
}

// checkZoneBounds refuses, reading and writing no data, a recorded hot zone
// the run cannot recover. The in-reencryption segment's size is not covered
// by the verification digest, so it is bounded before it sizes any
// allocation, read or write, as cryptsetup bounds rh->length.
func (r *reencryptRunner) checkZoneBounds(zone header.ReencryptRange) error {
	bad := func(detail string) error { return &errs.Error{Kind: ErrInvalidHeader, Detail: detail} }
	switch {
	case zone.Length == 0 || zone.Length%r.block != 0:
		return bad("the hot zone is not a whole number of checksum blocks")
	case zone.Length > reencryptMaxHotzoneLength:
		return bad("the hot zone exceeds the maximum length")
	case zone.Offset > r.dataSize || zone.Length > r.dataSize-zone.Offset:
		return bad("the hot zone lies outside the data area")
	}
	switch r.resilience {
	case header.ReencryptResilienceNone:
		// reencrypt_recover_segment has no recovery for REENC_PROTECTION_NONE.
		return bad("a hot zone under none resilience cannot be recovered")
	case header.ReencryptResilienceJournal:
		if zone.Length > r.areaSize {
			return bad("the hot zone is larger than the journal")
		}
	default:
		if zone.Length/r.block*r.hashSize > r.areaSize {
			return bad("the hot zone checksums exceed the reencrypt keyslot area")
		}
		if unit := r.recoveryUnit(); unit%r.block != 0 || zone.Length%unit != 0 {
			return bad("the hot zone is not a whole number of encryption sectors")
		}
	}
	return nil
}

// recoveryUnit is what checksum recovery resolves at once: the checksum
// block, or the encryption sector when the block is smaller. A sector is one
// XTS tweak, so it is decrypted whole and every block checksum inside it must
// confirm it.
func (r *reencryptRunner) recoveryUnit() uint64 {
	return max(r.block, r.old.sectorBytes, r.new.sectorBytes)
}

// recoverZone is reencrypt_recover_segment: it writes the hot zone under the
// new key, or nothing when the zone already holds that or is given up.
// untouched is what the run found before it stopped the mapping's I/O: the
// checkpoint that follows depends on it, so a zone that changed is refused.
func (r *reencryptRunner) recoverZone(ctx context.Context, zone header.ReencryptRange, untouched bool) error {
	buf, state, err := r.resolveZone(zone)
	if err != nil {
		return err
	}
	if (state == zoneUntouched) != untouched {
		return &errs.Error{Kind: ErrIO, Detail: fmt.Sprintf("the hot zone of %d bytes at %d changed while the run was starting", zone.Length, zone.Offset)}
	}
	if state != zoneToWrite {
		return nil
	}
	return r.writeData(ctx, zone.Offset, buf, "write the recovered hot zone")
}

// zoneState is what resolveZone found the medium to hold of a hot zone.
type zoneState int

const (
	// zoneDone is a zone already wholly under the new key.
	zoneDone zoneState = iota
	// zoneToWrite is a zone the recovery writes under the new key.
	zoneToWrite
	// zoneUntouched is a zone wholly under the old key whose write no
	// second recovery could repair: nothing of it was written, so the run
	// can return to the boundary before it.
	zoneUntouched
)

// resolveZone returns the ciphertext of the hot zone under the new key and
// what the medium holds of it. It writes nothing.
//
// Under checksum each block is brought to plaintext as recoverChecksumBlock
// confirms it (old, new or torn between the two at a sector boundary). The
// recovery write is itself exposed to a crash, and the checksums are all a
// second recovery has: where that write could tear an encryption sector
// (checksumWritesRecoverable), a zone written in part is refused, and one
// whose every block is still old is reported untouched. A zone already
// wholly under the new key needs no write.
func (r *reencryptRunner) resolveZone(zone header.ReencryptRange) (buf []byte, state zoneState, err error) {
	if err := r.checkZoneBounds(zone); err != nil {
		return nil, 0, err
	}
	if r.resilience == header.ReencryptResilienceJournal {
		buf, err = r.resolveJournal(zone)
		return buf, zoneToWrite, err
	}
	hashSize := r.hashSize
	stored := make([]byte, zone.Length/r.block*hashSize)
	if _, err := r.dev.reader().ReadAt(stored, r.areaOffset); err != nil {
		return nil, 0, &errs.Error{Kind: ErrIO, Detail: "failed to read the hot zone checksums", Err: err}
	}
	if buf, err = r.readData(zone.Offset, zone.Length); err != nil {
		return nil, 0, err
	}
	allOld := r.matchesChecksums(buf, stored)
	medium := bytes.Clone(buf)
	// Every unit is resolved before anything is written: a unit that is
	// neither confirmed old, confirmed new nor confirmed a tear of the two
	// leaves the volume as it is.
	unit := r.recoveryUnit()
	per := unit / r.block * hashSize
	for i := uint64(0); i < zone.Length/unit; i++ {
		rel := zone.Offset + i*unit
		if err := r.recoverChecksumBlock(buf[i*unit:(i+1)*unit], rel, stored[i*per:(i+1)*per]); err != nil {
			return nil, 0, err
		}
	}
	if err := r.new.crypt(r.newKey, buf, zone.Offset, false); err != nil {
		return nil, 0, err
	}
	if bytes.Equal(buf, medium) {
		return buf, zoneDone, nil
	}
	if err := r.checksumWritesRecoverable(); err != nil {
		if allOld {
			return nil, zoneUntouched, nil
		}
		return nil, 0, &errs.Error{Kind: errs.KindOf(err, ErrUnsupported), Detail: fmt.Sprintf(
			"the run stopped inside the hot zone of %d bytes at %d, and a crash while it is written again could leave a sector nothing restores; the volume is left as it is", zone.Length, zone.Offset), Err: err}
	}
	return buf, zoneToWrite, nil
}

// matchesChecksums reports whether b is whole checksum blocks and each has its
// checksum in want, in order.
func (r *reencryptRunner) matchesChecksums(b, want []byte) bool {
	hs := r.hashSize
	if r.block == 0 || uint64(len(b))%r.block != 0 || uint64(len(b))/r.block*hs != uint64(len(want)) {
		return false
	}
	for i := uint64(0); i < uint64(len(b))/r.block; i++ {
		h := r.sum()
		h.Write(b[i*r.block : (i+1)*r.block])
		if !bytes.Equal(h.Sum(nil), want[i*hs:(i+1)*hs]) {
			return false
		}
	}
	return true
}

// reencryptMaxTornUnits bounds the encryption sectors per checksum block
// whose every old/new mix recovery tries: 2^16 candidates for the one block
// a crash can tear. A block of more sectors is still confirmed wholly old or
// wholly new, and refused when it is neither.
const reencryptMaxTornUnits = 16

// recoverChecksumBlock brings one hot-zone unit (a checksum block, or an
// encryption sector of several checksum blocks) to plaintext in place. want
// holds the checksum of every checksum block of the unit's old ciphertext,
// in order, and a candidate matches only when each of them does. The unit
// is accepted only when the checksums confirm what it holds: as it is
// (old ciphertext), or with the encryption sectors read as new ciphertext
// turned back into old ciphertext (a block wholly rewritten, or one a crash
// tore at a sector boundary on a device that writes less than a block at a
// time). cryptsetup's reencrypt_recover_segment reads every mismatching block
// as wholly new, which commits a torn block corrupted; this reads a sector as
// new only where the checksum proves it, and refuses a block nothing proves.
func (r *reencryptRunner) recoverChecksumBlock(block []byte, rel uint64, want []byte) error {
	matches := func(b []byte) bool { return r.matchesChecksums(b, want) }
	if matches(block) {
		return r.old.crypt(r.oldKey, block, rel, true)
	}
	size := uint64(len(block))
	unit := max(r.old.sectorBytes, r.new.sectorBytes)
	if unit == 0 || unit > size || size%unit != 0 {
		unit = size
	}
	n := size / unit
	// newPlain holds each sector decrypted as new ciphertext, asOld the
	// same sector encrypted again as the old ciphertext it replaced.
	newPlain := bytes.Clone(block)
	if err := r.new.crypt(r.newKey, newPlain, rel, true); err != nil {
		return err
	}
	asOld := bytes.Clone(newPlain)
	if err := r.old.crypt(r.oldKey, asOld, rel, false); err != nil {
		return err
	}
	candidate := make([]byte, size)
	compose := func(mask uint64) {
		for j := uint64(0); j < n; j++ {
			src := block
			if mask&(1<<j) != 0 {
				src = asOld
			}
			copy(candidate[j*unit:(j+1)*unit], src[j*unit:(j+1)*unit])
		}
	}
	// The wholly rewritten block, the common state after a crash between
	// the zone write and its checkpoint, is tried first and needs no mix;
	// mixes are enumerated one at a time only when it does not match.
	if matches(asOld) {
		copy(block, newPlain)
		return nil
	}
	found, ok := uint64(0), false
	if n < 64 && n <= reencryptMaxTornUnits {
		all := uint64(1)<<n - 1
		for m := uint64(1); m < all; m++ {
			compose(m)
			if matches(candidate) {
				found, ok = m, true
				break
			}
		}
	}
	if !ok {
		return &errs.Error{Kind: ErrUnsupported, Detail: fmt.Sprintf(
			"the hot zone block at data byte %d matches its checksum neither as old ciphertext, as new ciphertext nor as a sector-wise mix of the two; the volume is left as it is", rel)}
	}
	// The sectors still old are decrypted with the old key; the rest are
	// the new-key plaintext already in newPlain.
	if err := r.old.crypt(r.oldKey, block, rel, true); err != nil {
		return err
	}
	for j := uint64(0); j < n; j++ {
		if found&(1<<j) != 0 {
			copy(block[j*unit:(j+1)*unit], newPlain[j*unit:(j+1)*unit])
		}
	}
	return nil
}

// resolveJournal is the journal case of reencrypt_recover_segment: the area
// holds the old ciphertext of the whole hot zone, which is decrypted with the
// old key at the zone's own IVs and encrypted with the new key. A crash while
// it is written back leaves the area as it was, so it can be done again.
func (r *reencryptRunner) resolveJournal(zone header.ReencryptRange) ([]byte, error) {
	buf := make([]byte, zone.Length)
	if _, err := r.dev.reader().ReadAt(buf, r.areaOffset); err != nil {
		return nil, &errs.Error{Kind: ErrIO, Detail: "failed to read the hot zone journal", Err: err}
	}
	if err := r.old.crypt(r.oldKey, buf, zone.Offset, true); err != nil {
		return nil, err
	}
	if err := r.new.crypt(r.newKey, buf, zone.Offset, false); err != nil {
		return nil, err
	}
	return buf, nil
}

// finish writes the final header as reencrypt_teardown_ok does: the single
// new segment, with the backup segments, the reencrypt keyslot, the
// verification digest, the old digest with its keyslots and the requirement
// removed, through the normal write path. The freed keyslot areas are wiped
// after the header no longer names them.
func (r *reencryptRunner) finish(ctx context.Context) error {
	m, s := r.m, r.state
	if reencryptChecksumGeometry(r.resilience, r.block, r.dataSize) != nil {
		// The data's end is off the grid of the checksum blocks, which the
		// final header no longer has.
		var err error
		if m, err = header.ReencryptWithResilience(m, s, header.ReencryptResilienceJournal); err != nil {
			return err
		}
		if s, _, err = m.ReencryptState(); err != nil {
			return err
		}
	}
	m, err := header.ReencryptCheckpoint(m, s, r.dataSize, 0, r.dataSize)
	if err != nil {
		return err
	}
	backups := []string{}
	for _, id := range sortedSegmentIDs(m) {
		if flagged := m.Segments[id]; flagged != nil && segmentIsBackup(m, id) {
			backups = append(backups, id)
		}
	}
	for _, id := range backups {
		delete(m.Segments, id)
	}
	for _, d := range m.Digests {
		if d != nil {
			d.Segments = slices.DeleteFunc(d.Segments, func(id string) bool { return slices.Contains(backups, id) })
		}
	}

	freed := freedKeyslots(m, s.OldDigest, s.KeyslotID)
	wipe, err := planKeyslotWipes(r.hdr, m, freed, s.KeyslotID)
	if err != nil {
		return err
	}
	for _, id := range freed {
		removeKeyslotFromMetadata(m, id)
	}
	delete(m.Digests, s.OldDigest)
	delete(m.Digests, s.VerificationDigest)
	if req := m.Config.Requirements; req != nil {
		req.Mandatory = slices.DeleteFunc(req.Mandatory, func(f string) bool { return f == s.Requirement })
		if len(req.Mandatory) == 0 {
			m.Config.Requirements = nil
		}
	}

	// The run's own requirement is gone, so the full guard applies:
	// EncodeMetadataForHeader refuses any requirement this package does not
	// implement and any header that breaks a structure rule.
	jsonData, area, err := header.EncodeMetadataForHeader(r.hdr, m)
	if err != nil {
		return reclassifyMetadataTooLarge(err)
	}
	if err := writeEncodedReencryptHeader(ctx, r.dev, r.hdr, jsonData, area, "write the LUKS2 header"); err != nil {
		return err
	}
	r.m = m
	for _, a := range wipe {
		if err := r.dev.writeArea(ctx, "wipe a freed keyslot area", a.offset, nil, a.size); err != nil {
			return err
		}
	}
	return nil
}

// areaSpan is a keyslot area in bytes of the device.
type areaSpan struct{ offset, size int64 }

func (a areaSpan) overlaps(b areaSpan) bool {
	return a.offset < b.offset+b.size && b.offset < a.offset+a.size
}

// freedKeyslots names the keyslots a finished rotation removes: every
// keyslot of the old key, used by the run or not, and the reencrypt keyslot
// runSlot ("" before the run has one).
func freedKeyslots(m *header.Metadata, oldDigest, runSlot string) []string {
	var ids []string
	if old := m.Digests[oldDigest]; old != nil {
		ids = slices.Clone(old.Keyslots)
	}
	if runSlot != "" && !slices.Contains(ids, runSlot) {
		ids = append(ids, runSlot)
	}
	return slices.DeleteFunc(ids, func(id string) bool { return m.Keyslots[id] == nil })
}

// planKeyslotWipes returns the areas of the freed keyslots, which finish
// overwrites, and refuses one the run must not overwrite: an area that is not
// inside the keyslots area, reaches a data segment or overlaps a keyslot that
// stays. The header's own checks tolerate damage to a single keyslot, so an
// unused one can name any bytes. runSlot's area is written all through the
// run, so it may overlap no other keyslot at all.
func planKeyslotWipes(hdr *header.BinaryHeader, m *header.Metadata, freed []string, runSlot string) ([]areaSpan, error) {
	span := func(id string) (areaSpan, error) {
		if err := checkKeyslotAreaConfined(hdr, m, id); err != nil {
			return areaSpan{}, err
		}
		offset, err := parseSize(m.Keyslots[id].Area.Offset)
		if err != nil {
			return areaSpan{}, err
		}
		size, err := parseSize(m.Keyslots[id].Area.Size)
		return areaSpan{offset, size}, err
	}
	var wipes []areaSpan
	for _, id := range freed {
		wipe, err := span(id)
		if err != nil {
			return nil, err
		}
		for _, other := range header.KeyslotIDsInScanOrder(m.Keyslots) {
			if other == id || (slices.Contains(freed, other) && id != runSlot && other != runSlot) {
				continue
			}
			stays, err := span(other)
			if err != nil {
				return nil, err
			}
			if wipe.overlaps(stays) {
				return nil, &errs.Error{Kind: ErrKeyslotAreaOverlap, Detail: fmt.Sprintf(
					"the rotation would overwrite keyslot %s's area [%d,%d), which overlaps keyslot %s's at [%d,%d)",
					id, wipe.offset, wipe.offset+wipe.size, other, stays.offset, stays.offset+stays.size)}
			}
		}
		wipes = append(wipes, wipe)
	}
	return wipes, nil
}

// segmentIsBackup reports whether segment id carries a backup- flag.
func segmentIsBackup(m *header.Metadata, id string) bool {
	state, in, err := m.ReencryptState()
	if err != nil || !in {
		return false
	}
	return id == state.BackupPrevious || id == state.BackupFinal || id == state.BackupMoved
}

func sortedSegmentIDs(m *header.Metadata) []string {
	ids := make([]string, 0, len(m.Segments))
	for id := range m.Segments {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
