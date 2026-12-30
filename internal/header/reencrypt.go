package header

// The read side of cryptsetup's online reencryption.
//
// cryptsetup keeps the state of an interrupted online reencryption in the
// header: one keyslot of type "reencrypt" carrying the mode, direction and
// resilience parameters; the backup-previous, backup-final and, after a data
// shift, backup-moved-segment segments; and a mandatory requirement flag
// (online-reencrypt, online-reencrypt-vN). This file reads and validates that
// state. It never changes it: every write to such a header is refused by the
// requirements guard (EncodeMetadata), and activation refuses it too.
//
// Every rule here mirrors a cryptsetup 2.7 function, named in its comment, and
// is no stricter than that function: a header cryptsetup writes is never
// refused.
//
// The reencrypt keyslot's own members (mode, direction) and its area's members
// (hash, sector_size, shift_size) are deliberately NOT typed fields of Keyslot
// and KeyslotArea: they are read from the members carried through unmodeled,
// so a read-modify-write keeps the object byte for byte as it came in. See
// Segment.HasIntegrity for the same pattern.

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"

	"github.com/jeremyhahn/go-luks2/internal/errs"
)

// Reencryption modes, directions and resilience (keyslot area) types, as
// cryptsetup spells them in the header.
const (
	ReencryptModeReencrypt = "reencrypt"
	ReencryptModeEncrypt   = "encrypt"
	ReencryptModeDecrypt   = "decrypt"

	ReencryptDirectionForward  = "forward"
	ReencryptDirectionBackward = "backward"

	ReencryptResilienceNone              = "none"
	ReencryptResilienceChecksum          = "checksum"
	ReencryptResilienceJournal           = "journal"
	ReencryptResilienceDatashift         = "datashift"
	ReencryptResilienceDatashiftChecksum = "datashift-checksum"
	ReencryptResilienceDatashiftJournal  = "datashift-journal"
)

// The segment flags cryptsetup looks reencryption segments up by
// (LUKS2_get_segment_id_by_flag).
const (
	SegmentFlagBackupPrevious = "backup-previous"
	SegmentFlagBackupFinal    = "backup-final"
	SegmentFlagBackupMoved    = "backup-moved-segment"
	SegmentFlagInReencryption = "in-reencryption"
)

// ReencryptKeyslot is the typed, read-only view of a reencrypt keyslot.
type ReencryptKeyslot struct {
	// Mode is reencrypt, encrypt or decrypt.
	Mode string
	// Direction is forward or backward.
	Direction string
	// Resilience is the area type: none, checksum, journal, datashift,
	// datashift-checksum or datashift-journal.
	Resilience string
	// Hash and SectorSize are set for the checksum resiliences only.
	Hash       string
	SectorSize uint32
	// ShiftSize is the data shift in bytes, set for the datashift
	// resiliences only.
	ShiftSize uint64
}

// Reencrypt returns the reencryption view of a keyslot of type "reencrypt",
// validated as cryptsetup validates it. It fails with ErrInvalidKeyslot for any
// other keyslot type or for a reencrypt keyslot cryptsetup would refuse.
func (k *Keyslot) Reencrypt() (ReencryptKeyslot, error) {
	return reencryptView("a keyslot", k)
}

// validateReencryptKeyslot is ValidateKeyslot's rule for a keyslot of type
// "reencrypt": reenc_keyslot_validate (lib/luks2/luks2_keyslot_reenc.c).
func validateReencryptKeyslot(id string, k *Keyslot) error {
	label := "a keyslot"
	if id != "" {
		label = fmt.Sprintf("keyslot %q", id)
	}
	_, err := reencryptView(label, k)
	return err
}

func reencryptKeyslotError(label, format string, args ...any) error {
	return &errs.Error{
		Kind:   errs.ErrInvalidKeyslot,
		Detail: fmt.Sprintf("reencrypt %s %s", label, fmt.Sprintf(format, args...)),
	}
}

// carriedString reads a string member carried through unmodeled.
func carriedString(u unknownFields, name string) (string, bool) {
	raw, present := u[name]
	if !present {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// reencryptView is reenc_keyslot_validate, returning what it validated.
func reencryptView(label string, k *Keyslot) (ReencryptKeyslot, error) {
	var view ReencryptKeyslot
	if k == nil {
		return view, reencryptKeyslotError(label, "is null")
	}
	if k.Type != "reencrypt" {
		return view, &errs.Error{
			Kind:   errs.ErrInvalidKeyslot,
			Detail: fmt.Sprintf("%s is of type %q, not a reencrypt keyslot", label, k.Type),
		}
	}
	// "area and area type are validated in general validation code"; the
	// view needs the type, so its absence is refused here as there.
	if k.Area == nil || k.Area.Type == "" {
		return view, reencryptKeyslotError(label, "has no area type")
	}
	// validate_json_uint32(key_size) && key_size == 1.
	if k.KeySize != 1 {
		return view, reencryptKeyslotError(label, "declares key_size %d; a reencrypt keyslot declares 1", k.KeySize)
	}
	mode, ok := carriedString(k.unknown, "mode")
	if !ok {
		return view, reencryptKeyslotError(label, "has no mode string")
	}
	direction, ok := carriedString(k.unknown, "direction")
	if !ok {
		return view, reencryptKeyslotError(label, "has no direction string")
	}
	switch mode {
	case ReencryptModeReencrypt, ReencryptModeEncrypt, ReencryptModeDecrypt:
	default:
		return view, reencryptKeyslotError(label, "declares mode %q; cryptsetup knows reencrypt, encrypt and decrypt", mode)
	}
	switch direction {
	case ReencryptDirectionForward, ReencryptDirectionBackward:
	default:
		return view, reencryptKeyslotError(label, "declares direction %q; cryptsetup knows forward and backward", direction)
	}
	view.Mode, view.Direction, view.Resilience = mode, direction, k.Area.Type

	area := k.Area.unknown
	checksum, datashift := false, false
	// The resilience types reenc_keyslot_load_resilience accepts; any other
	// is refused there ("Unsupported resilience mode"), so cryptsetup never
	// writes one and never resumes one.
	switch view.Resilience {
	case ReencryptResilienceNone, ReencryptResilienceJournal:
	case ReencryptResilienceChecksum:
		checksum = true
	case ReencryptResilienceDatashift, ReencryptResilienceDatashiftJournal:
		datashift = true
	case ReencryptResilienceDatashiftChecksum:
		checksum, datashift = true, true
	default:
		return view, reencryptKeyslotError(label, "declares the resilience (area type) %q, which cryptsetup does not know", view.Resilience)
	}
	if checksum {
		hash, ok := carriedString(area, "hash")
		if !ok {
			return view, reencryptKeyslotError(label, "declares %s resilience but its area has no hash string", view.Resilience)
		}
		raw := area["sector_size"]
		if !isJSONInteger(raw) {
			return view, reencryptKeyslotError(label, "declares %s resilience but its area has no integer sector_size", view.Resilience)
		}
		// validate_json_uint32, then sector_size >= SECTOR_SIZE and a power of two.
		size, err := strconv.ParseUint(string(raw), 10, 32)
		if err != nil || size < SectorSize || size > math.MaxUint32 || size&(size-1) != 0 {
			return view, reencryptKeyslotError(label, "declares checksum sector_size %s; it must be a power of two of at least %d", raw, SectorSize)
		}
		view.Hash, view.SectorSize = hash, uint32(size)
	}
	if datashift {
		text, ok := carriedString(area, "shift_size")
		if !ok {
			return view, reencryptKeyslotError(label, "declares %s resilience but its area has no shift_size string", view.Resilience)
		}
		shift, ok := parseNumberedUint64(text)
		// !shift_size, then MISALIGNED_512(shift_size).
		if !ok || shift == 0 || shift%SectorSize != 0 {
			return view, reencryptKeyslotError(label, "declares shift_size %q; it must be a positive multiple of %d bytes", text, SectorSize)
		}
		view.ShiftSize = shift
	}
	return view, nil
}

// ReencryptState is the state of an online reencryption a header records.
type ReencryptState struct {
	// Requirement is the mandatory requirement flag that declares the
	// reencryption, and Version its version: 1 for the unversioned
	// "online-reencrypt", N for "online-reencrypt-vN"
	// (LUKS2_config_get_reencrypt_version).
	Requirement string
	Version     int

	// KeyslotID is the reencrypt keyslot, and Keyslot its view.
	KeyslotID string
	Keyslot   ReencryptKeyslot

	// BackupPrevious, BackupFinal and BackupMoved are the ids of the segments
	// carrying those flags. BackupMoved is "" when there is none: only a
	// data shift moves a segment.
	BackupPrevious string
	BackupFinal    string
	BackupMoved    string

	// InReencryption names the regular segments flagged in-reencryption,
	// ascending; empty before the first hot zone and between hot zones.
	InReencryption []string

	// OldDigest is the digest naming the backup-previous segment
	// (LUKS2_reencrypt_digest_old) and NewDigest the one naming backup-final
	// (LUKS2_reencrypt_digest_new). Encrypt has no old digest and decrypt no
	// new one: that side is "".
	OldDigest string
	NewDigest string

	// VerificationDigest is the digest naming the reencrypt keyslot: the
	// reencryption metadata digest online-reencrypt-v2 and later add
	// (luks2_reencrypt_digest.c). "" for the unversioned requirement.
	VerificationDigest string
}

// onlineReencryptRequirement returns the declared online-reencrypt requirement
// flag, if any.
func (m *Metadata) onlineReencryptRequirement() (string, bool) {
	if m.Config == nil || m.Config.Requirements == nil {
		return "", false
	}
	for _, flag := range m.Config.Requirements.Mandatory {
		if isReencryptCandidateFlag(flag) {
			return flag, true
		}
	}
	return "", false
}

// reencryptVersion is LUKS2_config_get_reencrypt_version's parse of the flag.
func reencryptVersion(flag string) (int, error) {
	if flag == "online-reencrypt" {
		return 1, nil
	}
	// ParseUint, unlike Atoi, refuses a sign: "online-reencrypt-v+3" is no version.
	version, err := strconv.ParseUint(flag[len("online-reencrypt-v"):], 10, 31)
	if err != nil || version < 1 {
		return 0, headerStructureError("requirement %q does not name a reencryption version", flag)
	}
	return int(version), nil
}

// segmentByFlag is LUKS2_get_segment_id_by_flag: the lowest segment id whose
// flags hold flag exactly, or "".
func segmentByFlag(m *Metadata, flag string) string {
	for _, id := range sortedNumericIDs(m.Segments) {
		if flags, _ := segmentFlags(id, m.Segments[id]); slices.Contains(flags, flag) {
			return id
		}
	}
	return ""
}

// sortedNumericIDs returns ids in numeric order, non-numeric ones last.
func sortedNumericIDs[V any](m map[string]V) []string {
	ids := SortedIDs(m)
	slices.SortStableFunc(ids, func(a, b string) int {
		na, errA := strconv.Atoi(a)
		nb, errB := strconv.Atoi(b)
		switch {
		case errA == nil && errB == nil:
			return na - nb
		case errA == nil:
			return -1
		case errB == nil:
			return 1
		}
		return 0
	})
	return ids
}

// digestsNamingSegment returns every digest naming segment id, ascending.
func digestsNamingSegment(m *Metadata, segment string) []string {
	var out []string
	for _, id := range sortedNumericIDs(m.Digests) {
		if d := m.Digests[id]; d != nil && slices.Contains(d.Segments, segment) {
			out = append(out, id)
		}
	}
	return out
}

// reencryptDigests resolves the old and new digests and refuses an ambiguous
// pair: a backup segment named by two digests, or, in reencrypt mode, one
// digest naming both backups. Either would leave
// LUKS2_reencrypt_digest_old/new picking a key by digest-id order, which no
// header cryptsetup writes depends on.
func reencryptDigests(m *Metadata, previous, final, mode string) (string, string, error) {
	var old, next string
	for _, side := range []struct {
		segment, flag string
		into          *string
	}{{previous, SegmentFlagBackupPrevious, &old}, {final, SegmentFlagBackupFinal, &next}} {
		if side.segment == "" {
			continue
		}
		named := digestsNamingSegment(m, side.segment)
		if len(named) > 1 {
			return "", "", headerStructureError("the %s segment %s is named by digests %v; it must be named by at most one", side.flag, side.segment, named)
		}
		if len(named) == 1 {
			*side.into = named[0]
		}
	}
	if mode == ReencryptModeReencrypt && old != "" && old == next {
		return "", "", headerStructureError("digest %s names both the backup-previous and the backup-final segment, so the old and new volume keys cannot be told apart", old)
	}
	return old, next, nil
}

// validateReencryptDigestsStructure is the structural check that refuses a
// mid-reencryption header whose old and new digests contradict each other.
func validateReencryptDigestsStructure(metadata *Metadata) error {
	if _, ok := metadata.onlineReencryptRequirement(); !ok {
		return nil
	}
	mode := ""
	for _, id := range SortedIDs(metadata.Keyslots) {
		if k := metadata.Keyslots[id]; k != nil && k.Type == "reencrypt" {
			mode, _ = carriedString(k.unknown, "mode")
			break
		}
	}
	_, _, err := reencryptDigests(metadata,
		segmentByFlag(metadata, SegmentFlagBackupPrevious),
		segmentByFlag(metadata, SegmentFlagBackupFinal), mode)
	return err
}

// ReencryptRange is a stretch of the data in logical bytes: Offset counts
// from the start of the data, as cryptsetup's rh->offset does. Dynamic means
// the stretch runs to the end of the device and Length is then 0. A range
// with Length 0 that is not Dynamic is empty.
type ReencryptRange struct {
	Offset  uint64
	Length  uint64
	Dynamic bool
}

// end returns the first logical byte past r on a device of dataSize bytes.
func (r ReencryptRange) end(dataSize uint64) uint64 {
	if r.Dynamic {
		return dataSize
	}
	return r.Offset + r.Length
}

// ReencryptProgress is how far an online reencryption has run, read from the
// segment table cryptsetup last committed.
type ReencryptProgress struct {
	// Done is the data already in its final layout; Remaining the data not
	// yet processed. A forward run grows Done from offset 0, a backward run
	// grows it down from the end of the device.
	Done      ReencryptRange
	Remaining ReencryptRange
	// Hotzone is the in-reencryption segment when InHotzone: the zone that
	// was being rewritten when the table was committed, and that a resume
	// recovers first.
	Hotzone   ReencryptRange
	InHotzone bool
	// FixedLength is true when no regular segment is dynamic: cryptsetup
	// then takes the device size from the table (LUKS2_get_data_size).
	FixedLength bool
	// Complete is true when no data is left on the old side and no zone is
	// hot: only the final layout remains.
	Complete bool
}

// regularSegment is one non-backup segment with its logical place.
type regularSegment struct {
	id       string
	seg      *Segment
	pos      uint64
	size     uint64
	dynamic  bool
	hot      bool
	newSide  bool
	physical uint64
}

// reencryptSegmentNumber reads a segment offset or fixed size.
func reencryptSegmentNumber(id, member, text string) (uint64, error) {
	v, ok := parseNumberedUint64(text)
	if !ok {
		return 0, headerStructureError("%s declares %s %q, which is not a byte count", segmentLabel(id), member, text)
	}
	return v, nil
}

// regularSegments returns the non-backup segments in id order with their
// logical positions: each segment starts where the one before it ends.
func regularSegments(m *Metadata) ([]regularSegment, error) {
	var out []regularSegment
	var pos uint64
	for _, id := range sortedNumericIDs(m.Segments) {
		seg := m.Segments[id]
		if seg == nil {
			return nil, headerStructureError("%s is null", segmentLabel(id))
		}
		flags, err := segmentFlags(id, seg)
		if err != nil {
			return nil, err
		}
		// json_segments_count: backup segments are not part of the mapping.
		if hasFlagPrefix(flags, "backup-") {
			continue
		}
		if n := len(out); n > 0 && out[n-1].dynamic {
			return nil, headerStructureError("%s follows a dynamic segment", segmentLabel(id))
		}
		r := regularSegment{id: id, seg: seg, pos: pos, hot: slices.Contains(flags, SegmentFlagInReencryption)}
		if r.physical, err = reencryptSegmentNumber(id, "offset", seg.Offset); err != nil {
			return nil, err
		}
		if seg.Size == "dynamic" {
			r.dynamic = true
		} else if r.size, err = reencryptSegmentNumber(id, "size", seg.Size); err != nil {
			return nil, err
		}
		pos += r.size
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, headerStructureError("the header is in online reencryption but carries no regular segment")
	}
	return out, nil
}

// segmentOnNewSide tells a lone segment's side. A forward run's post table
// keeps one segment only at its end, a backward run's only before its first
// zone, so position cannot tell; the segment itself does. Encrypt ends in
// crypt, decrypt in linear, and reencrypt in the segment the new digest
// names (reencrypt_assign_segments).
func segmentOnNewSide(m *Metadata, s *ReencryptState, r regularSegment) bool {
	switch s.Keyslot.Mode {
	case ReencryptModeEncrypt:
		return r.seg.Type != "linear"
	case ReencryptModeDecrypt:
		return r.seg.Type == "linear"
	}
	named := digestsNamingSegment(m, r.id)
	return s.NewDigest != "" && slices.Contains(named, s.NewDigest) && !slices.Contains(named, s.OldDigest)
}

// reencryptNewDataOffset is the data offset of the final layout: the
// backup-final segment's offset (LUKS2_reencrypt_data_offset with new).
func reencryptNewDataOffset(m *Metadata, s *ReencryptState) (uint64, error) {
	seg := m.Segments[s.BackupFinal]
	if seg == nil {
		return 0, headerStructureError("the backup-final segment %s is missing", s.BackupFinal)
	}
	return reencryptSegmentNumber(s.BackupFinal, "offset", seg.Offset)
}

// Progress reads how far the reencryption has run. It mirrors cryptsetup's
// reencrypt_offset: an in-reencryption segment is the zone to recover, at
// its offset less the new data offset (LUKS2_reencrypt_data_offset);
// otherwise a forward run continues after its new segments
// (reencrypt_offset_forward: one segment, or two whose first is done) and a
// backward run below its old ones (reencrypt_offset_backward). A data shift
// that moved a segment tells the sides apart by segment type, as
// reencrypt_offset_backward_moved counts the linear segments. Progress
// refuses only what those functions refuse.
func (s *ReencryptState) Progress(m *Metadata) (ReencryptProgress, error) {
	var p ReencryptProgress
	segs, err := regularSegments(m)
	if err != nil {
		return p, err
	}
	newOffset, err := reencryptNewDataOffset(m, s)
	if err != nil {
		return p, err
	}
	forward := s.Keyslot.Direction == ReencryptDirectionForward
	moved := s.BackupMoved != ""

	hot := -1
	for i := range segs {
		if segs[i].hot {
			if hot >= 0 {
				return p, headerStructureError("more than one segment is in reencryption")
			}
			hot = i
		}
	}
	p.FixedLength = !segs[len(segs)-1].dynamic

	switch {
	case moved:
		// reencrypt_offset_backward_moved: the linear segments hold the
		// plaintext still to encrypt; decrypt turns crypt into linear.
		for i := range segs {
			linear := segs[i].seg.Type == "linear"
			segs[i].newSide = linear == (s.Keyslot.Mode == ReencryptModeDecrypt)
		}
	case hot >= 0:
		// reencrypt_make_hot_segments_forward/backward: new segments precede
		// the hot zone in a forward run and follow it in a backward one.
		for i := range segs {
			segs[i].newSide = (i < hot) == forward && i != hot
		}
	case len(segs) == 1:
		segs[0].newSide = segmentOnNewSide(m, s, segs[0])
	case len(segs) == 2:
		// reencrypt_offset_forward/backward: two segments are the done and
		// the remaining part.
		segs[0].newSide, segs[1].newSide = forward, !forward
	default:
		return p, headerStructureError("the reencryption carries %d regular segments and none in reencryption; cryptsetup resumes only from one or two", len(segs))
	}

	if hot >= 0 {
		h := segs[hot]
		if h.physical < newOffset {
			return p, headerStructureError("the segment in reencryption %s lies at %d, before the new data offset %d", h.id, h.physical, newOffset)
		}
		p.InHotzone = true
		p.Hotzone = ReencryptRange{Offset: h.physical - newOffset, Length: h.size, Dynamic: h.dynamic}
	}
	p.Done = sideRange(segs, true)
	p.Remaining = sideRange(segs, false)
	p.Complete = !p.InHotzone && p.Remaining == (ReencryptRange{})
	return p, nil
}

// sideRange is the logical span of the segments on one side.
func sideRange(segs []regularSegment, newSide bool) ReencryptRange {
	var r ReencryptRange
	first := true
	for _, x := range segs {
		if x.hot || x.newSide != newSide {
			continue
		}
		if first {
			r.Offset, first = x.pos, false
		}
		r.Length = x.pos + x.size - r.Offset
		if x.dynamic {
			r.Length, r.Dynamic = 0, true
		}
	}
	return r
}

// ReencryptSegmentsAt returns the segment table cryptsetup commits at a
// checkpoint of the run: with length > 0 the hot table it writes before
// rewriting the zone [offset, offset+length), with length 0 the table
// between zones once everything up to (forward) or from (backward) offset is
// done. dataSize is the data the run covers in bytes (rh->device_size); a
// fixed-length table must declare exactly that. The backup segments are
// appended at the first free ids, previous then final then moved
// (reencrypt_assign_segments_simple); digests are not assigned.
//
// The tables mirror reencrypt_make_segments: reencrypt_make_hot_segments_
// forward/backward and reencrypt_make_post_segments_forward/backward, with
// reencrypt_make_segment_new/old/reencrypt for each member; a data shift that
// moved a segment in an encryption mirrors
// reencrypt_make_hot_segments_encrypt_shift and
// _enc_create_segments_shift_after. A zone must be aligned to
// reencrypt_get_alignment (the larger sector size, or the checksum block),
// lie within the device, and not step back over data already done.
func ReencryptSegmentsAt(m *Metadata, s *ReencryptState, offset, length, dataSize uint64) (map[string]*Segment, error) {
	p, err := s.Progress(m)
	if err != nil {
		return nil, err
	}
	moved := s.BackupMoved != ""
	if moved && (s.Keyslot.Mode != ReencryptModeEncrypt || s.Keyslot.Direction != ReencryptDirectionBackward) {
		return nil, &errs.Error{
			Kind:   errs.ErrInvalidArgument,
			Detail: fmt.Sprintf("the segment table of a %s %s run with a moved segment is not modeled", s.Keyslot.Direction, s.Keyslot.Mode),
		}
	}
	if err := checkReencryptZone(m, s, p, offset, length, dataSize); err != nil {
		return nil, err
	}
	var regular []*Segment
	if moved {
		var verbatim bool
		if regular, verbatim, err = movedSegmentsAt(m, s, p, offset, length); err != nil {
			return nil, err
		}
		if verbatim {
			// The checkpoint is the table's own: it stands as written.
			out := make(map[string]*Segment, len(m.Segments))
			for id, seg := range m.Segments {
				out[id] = cloneSegment(seg)
			}
			return out, nil
		}
	} else if regular, err = segmentsAt(m, s, p, offset, length, dataSize); err != nil {
		return nil, err
	}
	out := make(map[string]*Segment, len(regular)+3)
	for i, seg := range regular {
		out[strconv.Itoa(i)] = seg
	}
	for _, id := range []string{s.BackupPrevious, s.BackupFinal, s.BackupMoved} {
		if id != "" {
			out[strconv.Itoa(len(out))] = cloneSegment(m.Segments[id])
		}
	}
	return out, nil
}

// ReencryptCheckpoint returns a deep copy of m carrying the segment table of
// ReencryptSegmentsAt for the checkpoint at offset/length, with every
// digest's segments list rewritten as cryptsetup's reencrypt_assign_segments
// writes it. Digest ids, keyslot lists and unmodeled members are kept; m is
// never changed. dataSize is the size of the data area in bytes, as for
// ReencryptSegmentsAt.
func ReencryptCheckpoint(m *Metadata, s *ReencryptState, offset, length, dataSize uint64) (*Metadata, error) {
	if m == nil || s == nil {
		return nil, headerStructureError("reencryption checkpoint needs metadata and state")
	}
	mode := s.Keyslot.Mode
	if mode != ReencryptModeEncrypt && m.Digests[s.OldDigest] == nil {
		return nil, headerStructureError("reencryption old digest %q is missing", s.OldDigest)
	}
	if mode != ReencryptModeDecrypt && m.Digests[s.NewDigest] == nil {
		return nil, headerStructureError("reencryption new digest %q is missing", s.NewDigest)
	}
	segs, err := ReencryptSegmentsAt(m, s, offset, length, dataSize)
	if err != nil {
		return nil, err
	}
	out, err := cloneReencryptMetadata(m)
	if err != nil {
		return nil, err
	}
	out.Segments = segs
	if err := reencryptAssignSegments(out, s, offset); err != nil {
		return nil, err
	}
	return out, nil
}

// cloneReencryptMetadata deep-copies m through its JSON form, which keeps
// every unmodeled member. The form is the on-disk one: json.Marshal would
// escape <, > and & inside those members.
func cloneReencryptMetadata(m *Metadata) (*Metadata, error) {
	raw, err := MarshalCanonicalJSON(m)
	if err != nil {
		return nil, headerStructureError("copy metadata: %v", err)
	}
	out := &Metadata{}
	if err := json.Unmarshal(raw, out); err != nil {
		return nil, headerStructureError("copy metadata: %v", err)
	}
	out.DroppedNullEntries = slices.Clone(m.DroppedNullEntries)
	return out, nil
}

// assignDigestSegment mirrors LUKS2_digest_segment_assign(..., 1): it appends
// segment to the digest's list once; an empty or missing digest is a no-op.
func assignDigestSegment(m *Metadata, digest, segment string) {
	d := m.Digests[digest]
	if digest == "" || d == nil || slices.Contains(d.Segments, segment) {
		return
	}
	d.Segments = append(d.Segments, segment)
}

// reencryptAssignSegments mirrors cryptsetup's reencrypt_assign_segments for
// the segment table already in m.
func reencryptAssignSegments(m *Metadata, s *ReencryptState, offset uint64) error {
	// LUKS2_digest_segment_assign with any segment, any digest and assign 0
	// first unassigns everything.
	for _, d := range m.Digests {
		d.Segments = []string{}
	}
	ids := sortedNumericIDs(m.Segments)
	mode := s.Keyslot.Mode
	if mode == ReencryptModeEncrypt || mode == ReencryptModeDecrypt {
		// reencrypt_assign_segments_simple: every crypt segment belongs to
		// the one digest of the mode, in segment order.
		digest := s.NewDigest
		if mode == ReencryptModeDecrypt {
			digest = s.OldDigest
		}
		for _, id := range ids {
			if m.Segments[id].Type == "crypt" {
				assignDigestSegment(m, digest, id)
			}
		}
		return nil
	}

	// reencrypt_assign_segments: the hot zone first, assigned to the new
	// digest and then the old one; then each regular segment to the digest
	// of its side; then the backups (reencrypt_add_backup_segment).
	var regular []string
	hot := -1
	for _, id := range ids {
		flags, err := segmentFlags(id, m.Segments[id])
		if err != nil {
			return err
		}
		if hasFlagPrefix(flags, "backup-") {
			continue
		}
		if slices.Contains(flags, SegmentFlagInReencryption) {
			hot = len(regular)
		}
		regular = append(regular, id)
	}
	if hot >= 0 {
		assignDigestSegment(m, s.NewDigest, regular[hot])
		assignDigestSegment(m, s.OldDigest, regular[hot])
	}
	forward := s.Keyslot.Direction == ReencryptDirectionForward
	for i, id := range regular {
		if i == hot {
			continue
		}
		// Forward runs leave new data before the hot zone and old data
		// after it; backward runs the reverse. Without a hot zone the
		// first segment is the done side only when offset > 0.
		var before bool
		if hot >= 0 {
			before = i < hot
		} else {
			before = i == 0 && offset > 0
		}
		if before == forward {
			assignDigestSegment(m, s.NewDigest, id)
		} else {
			assignDigestSegment(m, s.OldDigest, id)
		}
	}
	// cryptsetup's post rule (forward || scount == 1 ? new : old) for a
	// lone segment agrees with the side assignment above for every state
	// cryptsetup produces.
	if id := segmentByFlag(m, SegmentFlagBackupPrevious); id != "" && m.Segments[id].Type == "crypt" {
		assignDigestSegment(m, s.OldDigest, id)
	}
	if id := segmentByFlag(m, SegmentFlagBackupFinal); id != "" && m.Segments[id].Type == "crypt" {
		assignDigestSegment(m, s.NewDigest, id)
	}
	return nil
}

// ReencryptInitParams are the inputs of ReencryptInit. Digest values are
// inputs only: ReencryptInit computes no digest and handles no key.
type ReencryptInitParams struct {
	// Keyslot describes the reencrypt keyslot: mode, direction, resilience
	// and, by resilience, hash and sector size or shift size.
	Keyslot ReencryptKeyslot
	// Encryption and SectorSize describe the new crypt segment; unused in
	// decrypt mode.
	Encryption string
	SectorSize int
	// MoveFirstSegment is CRYPT_REENCRYPT_MOVE_FIRST_SEGMENT.
	MoveFirstSegment bool
	// DeviceSize is params->device_size in bytes; 0 means dynamic.
	DeviceSize uint64
	// DetachedHeader is true when the metadata device is not the data
	// device; it keeps keyslots_size as is for forward datashift runs.
	DetachedHeader bool
	// Version is the reencryption metadata version of the requirement flag.
	Version int
	// NewDigestID and NewDigest are the digest of the new volume key, with
	// its keyslots; absent in decrypt mode.
	NewDigestID string
	NewDigest   *Digest
	// VerificationDigestID and VerificationDigest are the reencryption
	// metadata digest; required from version 2 on, absent for version 1.
	VerificationDigestID string
	VerificationDigest   *Digest
}

func reencryptArgError(format string, args ...any) error {
	return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: fmt.Sprintf(format, args...)}
}

// canonicalID reports whether id is a decimal object id as cryptsetup writes.
func canonicalID(id string) bool {
	n, err := strconv.Atoi(id)
	return err == nil && n >= 0 && strconv.Itoa(n) == id
}

// ReencryptInit returns a deep copy of m with the metadata cryptsetup's
// reencrypt_init writes for an online reencryption: the reencrypt keyslot,
// the backup segments, the new and verification digests and the
// online-reencrypt requirement. m is never changed.
func ReencryptInit(m *Metadata, p ReencryptInitParams) (*Metadata, error) {
	if m == nil || m.Config == nil {
		return nil, headerStructureError("reencryption init needs metadata with a config")
	}
	if err := checkReencryptInitParams(p); err != nil {
		return nil, err
	}
	if err := checkReencryptInitHeader(m); err != nil {
		return nil, err
	}
	mode := p.Keyslot.Mode
	// reencrypt_make_backup_segments: LUKS2_digest_by_segment(CRYPT_DEFAULT_SEGMENT).
	var oldDigest string
	if mode != ReencryptModeEncrypt {
		if digests := digestsNamingSegment(m, firstRegularID(m)); len(digests) > 0 {
			oldDigest = digests[0]
		} else {
			return nil, headerStructureError("%s mode needs a digest naming the default segment", mode)
		}
		if p.NewDigestID == oldDigest {
			return nil, reencryptArgError("new digest id %q is the old digest's", oldDigest)
		}
	}
	for _, id := range []string{p.NewDigestID, p.VerificationDigestID} {
		if id != "" && m.Digests[id] != nil && id != oldDigest {
			return nil, reencryptArgError("digest id %q is already in use", id)
		}
	}
	// LUKS2_keyslot_find_empty(cd, hdr, 0).
	rkID := ""
	for i := 0; i < MaxKeyslots; i++ {
		if id := strconv.Itoa(i); m.Keyslots[id] == nil {
			rkID = id
			break
		}
	}
	if rkID == "" {
		return nil, headerStructureError("no free keyslot id for the reencrypt keyslot")
	}

	out, err := cloneReencryptMetadata(m)
	if err != nil {
		return nil, err
	}
	if mode != ReencryptModeDecrypt {
		d, err := cloneDigest(p.NewDigest)
		if err != nil {
			return nil, err
		}
		d.Segments = []string{}
		out.Digests[p.NewDigestID] = d
	}
	finalOffset, err := reencryptMakeBackupSegments(out, p, oldDigest)
	if err != nil {
		return nil, err
	}
	// reencrypt_make_backup_segments: a forward datashift run on a header
	// that shares the data device shrinks keyslots_size up to the new data
	// offset (LUKS2_set_keyslots_size).
	if p.Keyslot.Direction == ReencryptDirectionForward && p.Keyslot.ShiftSize != 0 && !p.DetachedHeader {
		if err := reencryptSetKeyslotsSize(out.Config, finalOffset); err != nil {
			return nil, err
		}
	}
	// LUKS2_keyslot_reencrypt_allocate.
	area, err := reencryptAllocateArea(out, p.Keyslot)
	if err != nil {
		return nil, err
	}
	zero := 0
	out.Keyslots[rkID] = &Keyslot{
		Type:     "reencrypt",
		KeySize:  1,
		Area:     area,
		Priority: &zero,
		unknown: unknownFields{
			"mode":      jsonString(p.Keyslot.Mode),
			"direction": jsonString(p.Keyslot.Direction),
		},
	}
	// LUKS2_keyslot_reencrypt_digest_create: the verification digest names
	// the reencrypt keyslot and no segment.
	if p.Version >= 2 {
		d, err := cloneDigest(p.VerificationDigest)
		if err != nil {
			return nil, err
		}
		d.Keyslots, d.Segments = []string{rkID}, []string{}
		out.Digests[p.VerificationDigestID] = d
	}
	// LUKS2_config_set_requirement_version: the requirement flag goes last.
	flag := "online-reencrypt"
	if p.Version >= 2 {
		flag = fmt.Sprintf("online-reencrypt-v%d", p.Version)
	}
	if out.Config.Requirements == nil {
		out.Config.Requirements = &Requirements{}
	}
	out.Config.Requirements.Mandatory = append(out.Config.Requirements.Mandatory, flag)
	return out, nil
}

func jsonString(s string) json.RawMessage {
	raw, _ := json.Marshal(s) // a string always marshals
	return raw
}

func cloneDigest(d *Digest) (*Digest, error) {
	raw, err := MarshalCanonicalJSON(d)
	if err != nil {
		return nil, reencryptArgError("copy digest: %v", err)
	}
	out := &Digest{}
	if err := json.Unmarshal(raw, out); err != nil {
		return nil, reencryptArgError("copy digest: %v", err)
	}
	return out, nil
}

// checkReencryptInitParams refuses parameters cryptsetup never writes.
func checkReencryptInitParams(p ReencryptInitParams) error {
	if p.Version < 1 {
		return reencryptArgError("reencryption version %d; versions start at 1", p.Version)
	}
	view, err := reencryptView("reencrypt keyslot", reencryptKeyslotJSON(p.Keyslot, 0, 0))
	if err != nil {
		return reencryptArgError("reencrypt keyslot: %v", err)
	}
	switch view.Resilience {
	case ReencryptResilienceDatashift, ReencryptResilienceDatashiftJournal, ReencryptResilienceDatashiftChecksum:
	default:
		if p.Keyslot.ShiftSize != 0 {
			return reencryptArgError("shift size %d with %s resilience", p.Keyslot.ShiftSize, view.Resilience)
		}
	}
	mode := p.Keyslot.Mode
	// reencrypt_init: moving the first segment is an encrypt-mode feature,
	// and ReencryptSegmentsAt reads it back only for backward runs.
	if p.MoveFirstSegment && (mode != ReencryptModeEncrypt || p.Keyslot.Direction != ReencryptDirectionBackward) {
		return reencryptArgError("moving the first segment needs encrypt mode and backward direction")
	}
	if mode == ReencryptModeDecrypt {
		if p.NewDigest != nil || p.NewDigestID != "" {
			return reencryptArgError("decrypt mode takes no new digest")
		}
	} else {
		if p.NewDigest == nil || !canonicalID(p.NewDigestID) {
			return reencryptArgError("%s mode needs a new digest with a numeric id", mode)
		}
		if p.Encryption == "" {
			return reencryptArgError("%s mode needs the new segment encryption", mode)
		}
		if p.SectorSize < SectorSize || p.SectorSize > 4096 || p.SectorSize&(p.SectorSize-1) != 0 {
			return reencryptArgError("new segment sector size %d", p.SectorSize)
		}
	}
	if p.Version >= 2 {
		if p.VerificationDigest == nil || !canonicalID(p.VerificationDigestID) {
			return reencryptArgError("reencryption version %d needs a verification digest with a numeric id", p.Version)
		}
		if p.VerificationDigestID == p.NewDigestID {
			return reencryptArgError("verification and new digests share id %q", p.NewDigestID)
		}
	} else if p.VerificationDigest != nil || p.VerificationDigestID != "" {
		return reencryptArgError("reencryption version 1 takes no verification digest")
	}
	return nil
}

// checkReencryptInitHeader refuses a header already in reencryption.
func checkReencryptInitHeader(m *Metadata) error {
	if _, in, err := m.ReencryptState(); in || err != nil {
		return headerStructureError("header is already in reencryption")
	}
	for _, id := range sortedNumericIDs(m.Keyslots) {
		if k := m.Keyslots[id]; k != nil && k.Type == "reencrypt" {
			return headerStructureError("keyslot %s is a reencrypt keyslot", id)
		}
	}
	if len(m.Segments) == 0 {
		return headerStructureError("header has no segment")
	}
	for _, id := range sortedNumericIDs(m.Segments) {
		flags, err := segmentFlags(id, m.Segments[id])
		if err != nil {
			return err
		}
		if hasFlagPrefix(flags, "backup-") || slices.Contains(flags, SegmentFlagInReencryption) {
			return headerStructureError("segment %s is a reencryption segment", id)
		}
	}
	return nil
}

// reencryptKeyslotJSON builds the reencrypt keyslot as
// LUKS2_keyslot_reencrypt_allocate and reenc_keyslot_store_data write it.
func reencryptKeyslotJSON(k ReencryptKeyslot, offset, size uint64) *Keyslot {
	area := &KeyslotArea{
		Type:    k.Resilience,
		Offset:  strconv.FormatUint(offset, 10),
		Size:    strconv.FormatUint(size, 10),
		unknown: unknownFields{},
	}
	switch k.Resilience {
	case ReencryptResilienceChecksum, ReencryptResilienceDatashiftChecksum:
		area.unknown["hash"] = jsonString(k.Hash)
		area.unknown["sector_size"] = json.RawMessage(strconv.FormatUint(uint64(k.SectorSize), 10))
	}
	switch k.Resilience {
	case ReencryptResilienceDatashift, ReencryptResilienceDatashiftJournal, ReencryptResilienceDatashiftChecksum:
		area.unknown["shift_size"] = jsonString(strconv.FormatUint(k.ShiftSize, 10))
	}
	return &Keyslot{
		Type:    "reencrypt",
		KeySize: 1,
		Area:    area,
		unknown: unknownFields{"mode": jsonString(k.Mode), "direction": jsonString(k.Direction)},
	}
}

// ReencryptWithResilience returns a deep copy of m whose reencrypt keyslot
// records resilience in place of its own, with the same mode, direction,
// area, priority and unmodeled members: cryptsetup's change of resilience on resume
// (reencrypt_update_flag with a new reenc_keyslot_store_data). A checksum,
// journal or none run may move to journal or none; a data shift may not.
// The verification digest, which covers the keyslot, is the caller's to
// recompute; m is never changed.
func ReencryptWithResilience(m *Metadata, s *ReencryptState, resilience string) (*Metadata, error) {
	if m == nil || s == nil {
		return nil, headerStructureError("a resilience change needs metadata and state")
	}
	switch resilience {
	case ReencryptResilienceJournal, ReencryptResilienceNone:
	default:
		return nil, headerStructureError("a reencryption can move to journal or none resilience, not %q", resilience)
	}
	switch s.Keyslot.Resilience {
	case ReencryptResilienceChecksum, ReencryptResilienceJournal, ReencryptResilienceNone:
	default:
		return nil, headerStructureError("a %s reencryption cannot change its resilience", s.Keyslot.Resilience)
	}
	old := m.Keyslots[s.KeyslotID]
	if old == nil || old.Area == nil {
		return nil, headerStructureError("reencrypt keyslot %s has no area", s.KeyslotID)
	}
	if _, err := strconv.ParseUint(old.Area.Offset, 10, 64); err != nil {
		return nil, headerStructureError("reencrypt keyslot area offset %q", old.Area.Offset)
	}
	if _, err := strconv.ParseUint(old.Area.Size, 10, 64); err != nil {
		return nil, headerStructureError("reencrypt keyslot area size %q", old.Area.Size)
	}
	out, err := cloneReencryptMetadata(m)
	if err != nil {
		return nil, err
	}
	// The copy is changed in place, so a member this package does not model
	// stays on the keyslot and on its area; only the fields of the checksum
	// mode go.
	area := out.Keyslots[s.KeyslotID].Area
	area.Type = resilience
	delete(area.unknown, "hash")
	delete(area.unknown, "sector_size")
	return out, nil
}

// reencryptAllocateArea mirrors LUKS2_keyslot_reencrypt_allocate: a plain
// datashift run takes the first gap of one AF-split byte
// (LUKS2_find_area_gap); every other resilience takes the largest gap
// (LUKS2_find_area_max_gap).
func reencryptAllocateArea(m *Metadata, k ReencryptKeyslot) (*KeyslotArea, error) {
	geo, err := configGeometry(m.Config)
	if err != nil {
		return nil, err
	}
	start := 2 * geo.metadataSize
	end := start + geo.keyslotsSize
	type span struct{ offset, length uint64 }
	var areas []span
	for _, id := range sortedNumericIDs(m.Keyslots) {
		ks := m.Keyslots[id]
		if ks == nil || ks.Area == nil {
			continue
		}
		off, ok1 := parseNumberedUint64(ks.Area.Offset)
		size, ok2 := parseNumberedUint64(ks.Area.Size)
		if ok1 && ok2 && size != 0 {
			areas = append(areas, span{off, size})
		}
	}
	slices.SortStableFunc(areas, func(a, b span) int {
		switch {
		case a.offset < b.offset:
			return -1
		case a.offset > b.offset:
			return 1
		}
		return 0
	})
	var offset, length uint64
	if k.Resilience == ReencryptResilienceDatashift {
		// LUKS2_find_area_gap(cd, hdr, 1, ...).
		length = roundUp4096(1 * AFStripes)
		offset = start
		for _, a := range areas {
			if offset+length <= a.offset {
				break
			}
			offset = roundUp4096(a.offset + a.length)
		}
		if offset+length > end {
			return nil, headerStructureError("no free keyslot area of %d bytes for the reencrypt keyslot", length)
		}
	} else {
		// LUKS2_find_area_max_gap: the largest gap, the first one on ties.
		at := start
		for _, a := range areas {
			if a.offset > at && a.offset-at > length {
				offset, length = at, a.offset-at
			}
			at = max(at, a.offset+a.length)
		}
		if end > at && end-at > length {
			offset, length = at, end-at
		}
		if length == 0 {
			return nil, headerStructureError("no free keyslot area for the reencrypt keyslot")
		}
	}
	return reencryptKeyslotJSON(k, offset, length).Area, nil
}

func roundUp4096(n uint64) uint64 {
	return (n + 4095) &^ 4095
}

// reencryptSetKeyslotsSize mirrors LUKS2_set_keyslots_size.
func reencryptSetKeyslotsSize(c *Config, dataOffset uint64) error {
	geo, err := configGeometry(c)
	if err != nil {
		return err
	}
	if dataOffset < 2*geo.metadataSize {
		return headerStructureError("new data offset %d is inside the metadata areas", dataOffset)
	}
	size := min(dataOffset-2*geo.metadataSize, MaxKeyslotsSize)
	size -= size % 4096
	c.KeyslotsSize = strconv.FormatUint(size, 10)
	return nil
}

// reencryptMakeBackupSegments mirrors reencrypt_make_backup_segments. It
// adds the backup segments to m, assigns them to the digests and returns
// the new data offset.
func reencryptMakeBackupSegments(m *Metadata, p ReencryptInitParams, oldDigest string) (uint64, error) {
	mode := p.Keyslot.Mode
	// LUKS2_get_data_offset: the minimal segment offset.
	var dataOffset uint64
	ids := sortedNumericIDs(m.Segments)
	for i, id := range ids {
		off, ok := parseNumberedUint64(m.Segments[id].Offset)
		if !ok {
			return 0, headerStructureError("segment %s has offset %q", id, m.Segments[id].Offset)
		}
		if i == 0 || off < dataOffset {
			dataOffset = off
		}
	}
	// LUKS2_segment_first_unused_id: one past the largest id.
	next := 0
	for _, id := range ids {
		if n, err := strconv.Atoi(id); err == nil && n >= next {
			next = n + 1
		}
	}
	add := func(seg *Segment, flag string) (string, error) {
		if err := addSegmentFlag(seg, flag); err != nil {
			return "", err
		}
		id := strconv.Itoa(next)
		next++
		m.Segments[id] = seg
		return id, nil
	}
	first := m.Segments["0"]
	if p.MoveFirstSegment {
		if first == nil {
			return 0, headerStructureError("moving the first segment needs segment 0")
		}
		id, err := add(cloneSegment(first), SegmentFlagBackupMoved)
		if err != nil {
			return 0, err
		}
		if first.Type == "crypt" {
			assignDigestSegment(m, oldDigest, id)
		}
	}

	var previous *Segment
	switch {
	case oldDigest != "" && p.MoveFirstSegment:
		iv, ok := parseNumberedUint64(first.IVTweak)
		if !ok {
			return 0, headerStructureError("segment 0 has iv_tweak %q", first.IVTweak)
		}
		var size *uint64
		if p.DeviceSize != 0 {
			size = &p.DeviceSize
		}
		previous = reencryptMakeSegment(true, first, dataOffset, iv*SectorSize, size, false)
	case oldDigest != "":
		previous = cloneSegment(m.Segments[firstRegularID(m)])
	default:
		// Encrypt mode: a linear segment over the data (LUKS2_get_data_size).
		var total uint64
		size := &total
		for _, id := range ids {
			n, ok := parseNumberedUint64(m.Segments[id].Size)
			if !ok {
				size = nil
				break
			}
			total += n
		}
		if total == 0 {
			size = nil
		}
		at := dataOffset
		if p.MoveFirstSegment {
			at = 0
		}
		previous = reencryptMakeSegment(false, nil, at, 0, size, false)
	}
	id, err := add(previous, SegmentFlagBackupPrevious)
	if err != nil {
		return 0, err
	}
	assignDigestSegment(m, oldDigest, id)

	// modify_offset: forward runs move the data down, backward runs up;
	// encrypt mode keeps the offset.
	finalOffset := dataOffset
	if mode != ReencryptModeEncrypt {
		shift := p.Keyslot.ShiftSize
		if p.Keyslot.Direction == ReencryptDirectionForward {
			if finalOffset < shift {
				return 0, headerStructureError("shift %d exceeds the data offset %d", shift, finalOffset)
			}
			finalOffset -= shift
		} else {
			finalOffset += shift
		}
	}
	var final *Segment
	if mode == ReencryptModeDecrypt {
		final = reencryptMakeSegment(false, nil, finalOffset, 0, nil, false)
	} else {
		final = reencryptMakeSegment(true, &Segment{Encryption: p.Encryption, SectorSize: p.SectorSize}, finalOffset, 0, nil, false)
	}
	id, err = add(final, SegmentFlagBackupFinal)
	if err != nil {
		return 0, err
	}
	assignDigestSegment(m, p.NewDigestID, id)
	return finalOffset, nil
}

// addSegmentFlag mirrors LUKS2_segment_set_flag: it appends flag to the
// segment's flags list.
func addSegmentFlag(seg *Segment, flag string) error {
	flags, err := segmentFlags("", seg)
	if err != nil {
		return err
	}
	raw, err := MarshalCanonicalJSON(append(flags, flag))
	if err != nil {
		return headerStructureError("segment flags: %v", err)
	}
	if seg.unknown == nil {
		seg.unknown = unknownFields{}
	}
	seg.unknown["flags"] = raw
	return nil
}

// checkReencryptZone refuses a checkpoint cryptsetup would never write.
func checkReencryptZone(m *Metadata, s *ReencryptState, p ReencryptProgress, offset, length, dataSize uint64) error {
	if dataSize == 0 || dataSize%SectorSize != 0 {
		return headerStructureError("the reencryption data size %d is not a positive multiple of %d bytes", dataSize, SectorSize)
	}
	if p.FixedLength {
		segs, err := regularSegments(m)
		if err != nil {
			return err
		}
		last := segs[len(segs)-1]
		if recorded := last.pos + last.size; recorded != dataSize {
			return headerStructureError("the segment table records a fixed length of %d bytes, not %d", recorded, dataSize)
		}
	}
	if offset > dataSize || length > dataSize-offset {
		return headerStructureError("the zone at %d of %d bytes runs past the end of the %d-byte data", offset, length, dataSize)
	}
	align := reencryptAlignment(m, s)
	// The last zone is clamped to the device end, which only the sector
	// size aligns (reencrypt_offset_backward, reencrypt_next_hotzone).
	if offset%align != 0 || (length%align != 0 && offset+length != dataSize) {
		return headerStructureError("the zone at %d of %d bytes is not aligned to %d bytes", offset, length, align)
	}
	if s.Keyslot.Direction == ReencryptDirectionForward {
		done := p.Done.end(dataSize)
		if p.InHotzone {
			done = p.Hotzone.Offset
		}
		if offset < done {
			return headerStructureError("the zone at %d steps back over data done up to %d", offset, done)
		}
		return nil
	}
	left := p.Remaining.end(dataSize)
	if p.InHotzone {
		left = p.Hotzone.end(dataSize)
	}
	if offset+length > left {
		return headerStructureError("the zone ending at %d steps back over data done from %d", offset+length, left)
	}
	return nil
}

// reencryptAlignment mirrors reencrypt_get_alignment: the larger of the old
// and the new sector size (a linear side counts as 512), or the checksum
// block of checksum resilience when larger. The device block size it also
// takes is not known from the header.
func reencryptAlignment(m *Metadata, s *ReencryptState) uint64 {
	align := uint64(SectorSize)
	for _, id := range []string{s.BackupPrevious, s.BackupFinal} {
		seg := m.Segments[id]
		if seg == nil || !segmentTypeCarriesCrypt(seg.Type) {
			continue
		}
		if size := seg.SectorSize; size > 0 {
			align = max(align, uint64(size))
		}
	}
	return max(align, uint64(s.Keyslot.SectorSize))
}

// segmentsAt builds the regular segments of a run without a moved segment.
func segmentsAt(m *Metadata, s *ReencryptState, p ReencryptProgress, offset, length, dataSize uint64) ([]*Segment, error) {
	newOffset, err := reencryptNewDataOffset(m, s)
	if err != nil {
		return nil, err
	}
	var shift uint64
	switch s.Keyslot.Resilience {
	case ReencryptResilienceDatashift, ReencryptResilienceDatashiftChecksum, ReencryptResilienceDatashiftJournal:
		shift = s.Keyslot.ShiftSize // data_shift_value
	}
	end := offset + length
	// rh->fixed_length: the remainder keeps a recorded size.
	rest := func(from uint64) *uint64 {
		if !p.FixedLength {
			return nil
		}
		v := dataSize - from
		return &v
	}
	var out []*Segment
	if s.Keyslot.Direction == ReencryptDirectionForward {
		// reencrypt_make_hot_segments_forward and
		// reencrypt_make_post_segments_forward.
		if offset > 0 {
			var size *uint64
			if length > 0 || end < dataSize {
				size = &offset
			}
			out = append(out, reencryptNewSegment(m, s, newOffset, 0, size, false))
		}
		if length > 0 {
			out = append(out, reencryptNewSegment(m, s, newOffset, offset, &length, true))
		}
		if end < dataSize {
			out = append(out, reencryptOldSegment(m, s, newOffset+shift, end, rest(end)))
		}
		return out, nil
	}
	// reencrypt_make_hot_segments_backward and
	// reencrypt_make_post_segments_backward.
	if offset > 0 {
		// The old part is segment 0 of the current table, cut short.
		old := cloneSegment(m.Segments[firstRegularID(m)])
		if length > 0 || offset < dataSize || old.Size != "dynamic" {
			old.Size = strconv.FormatUint(offset, 10)
		}
		out = append(out, old)
	}
	if length > 0 {
		out = append(out, reencryptNewSegment(m, s, newOffset, offset, &length, true))
	}
	if end < dataSize {
		var size *uint64
		if end > 0 {
			size = rest(end)
		}
		out = append(out, reencryptNewSegment(m, s, newOffset, end, size, false))
	}
	return out, nil
}

// firstRegularID is the id of segment 0 of the table, which a backward run
// copies for its old part.
func firstRegularID(m *Metadata) string {
	for _, id := range sortedNumericIDs(m.Segments) {
		if flags, _ := segmentFlags(id, m.Segments[id]); !hasFlagPrefix(flags, "backup-") {
			return id
		}
	}
	return ""
}

// movedSegmentsAt builds the regular segments of an encryption whose data
// shift moved its first segment. The hot table follows
// reencrypt_make_hot_segments_encrypt_shift from the table between zones;
// the table between zones follows _enc_create_segments_shift_after from the
// hot table, so it is known only at the run's own boundary.
func movedSegmentsAt(m *Metadata, s *ReencryptState, p ReencryptProgress, offset, length uint64) ([]*Segment, bool, error) {
	segs, err := regularSegments(m)
	if err != nil {
		return nil, false, err
	}
	current := make([]*Segment, len(segs))
	for i, x := range segs {
		current[i] = cloneSegment(x.seg)
	}
	newOffset, err := reencryptNewDataOffset(m, s)
	if err != nil {
		return nil, false, err
	}
	left := p.Remaining.Offset + p.Remaining.Length
	if p.InHotzone {
		if length > 0 {
			// The hot table is built from the table between zones, which
			// a hot table no longer shows; resuming the same zone writes
			// the same table.
			if offset != p.Hotzone.Offset || length != p.Hotzone.Length {
				return nil, false, headerStructureError("the zone at %d of %d bytes is not the hot zone at %d of %d bytes", offset, length, p.Hotzone.Offset, p.Hotzone.Length)
			}
			return nil, true, nil
		}
		if offset != p.Hotzone.Offset {
			return nil, false, headerStructureError("the table between zones is known only at the hot zone's start %d, not %d", p.Hotzone.Offset, offset)
		}
		return shiftAfter(segs, current, offset, newOffset, p.Hotzone.Length), false, nil
	}
	if length == 0 {
		if offset != left {
			return nil, false, headerStructureError("the table between zones is known only at the run's boundary %d, not %d", left, offset)
		}
		return nil, true, nil
	}
	// The shifted zone always ends where the linear data ends
	// (reencrypt_offset_backward_moved).
	if offset+length != left {
		return nil, false, headerStructureError("the zone at %d of %d bytes does not end at the linear data's end %d", offset, length, left)
	}
	last, crypt := -1, -1
	for i, x := range segs {
		if x.seg.Type == "linear" {
			last = i
		} else if x.seg.Type == "crypt" && crypt < 0 {
			crypt = i
		}
	}
	out := append([]*Segment(nil), current[:last]...)
	if segs[last].size > length {
		shrunk := current[last]
		shrunk.Size = strconv.FormatUint(segs[last].size-length, 10)
		out = append(out, shrunk)
	}
	out = append(out, reencryptNewSegment(m, s, newOffset, offset, &length, true))
	if crypt >= 0 {
		out = append(out, current[crypt])
	}
	return out, false, nil
}

// shiftAfter mirrors _enc_create_segments_shift_after on a hot table.
func shiftAfter(segs []regularSegment, hot []*Segment, offset, newOffset, length uint64) []*Segment {
	r := 0
	for i, x := range segs {
		if x.hot {
			r = i
		}
	}
	out := append([]*Segment(nil), hot[:r]...)
	var next *Segment
	var size uint64
	if r+1 < len(hot) {
		next = hot[r+1]
		next.Offset = strconv.FormatUint(offset+newOffset, 10)
		next.IVTweak = strconv.FormatUint(offset/SectorSize, 10)
		size = segs[r+1].size + length
	} else {
		next = hot[r]
		removeSegmentFlag(next, SegmentFlagInReencryption)
		size = length
	}
	next.Size = "dynamic"
	if r > 0 {
		next.Size = strconv.FormatUint(size, 10)
	}
	return append(out, next)
}

// reencryptNewSegment mirrors reencrypt_make_segment_new (hot false) and
// reencrypt_make_segment_reencrypt (hot true): a crypt segment in the new
// cipher, or a linear one for a decryption. size nil is dynamic.
func reencryptNewSegment(m *Metadata, s *ReencryptState, dataOffset, at uint64, size *uint64, hot bool) *Segment {
	return reencryptMakeSegment(s.Keyslot.Mode != ReencryptModeDecrypt, m.Segments[s.BackupFinal], dataOffset+at, at, size, hot)
}

// reencryptOldSegment mirrors reencrypt_make_segment_old: a crypt segment in
// the old cipher, or a linear one for an encryption.
func reencryptOldSegment(m *Metadata, s *ReencryptState, dataOffset, at uint64, size *uint64) *Segment {
	return reencryptMakeSegment(s.Keyslot.Mode != ReencryptModeEncrypt, m.Segments[s.BackupPrevious], dataOffset+at, at, size, false)
}

// reencryptMakeSegment mirrors json_segment_create_crypt and
// json_segment_create_linear: a linear segment carries no iv_tweak,
// encryption or sector_size, and the in-reencryption flag is the only flag.
func reencryptMakeSegment(crypt bool, cipher *Segment, offset, logical uint64, size *uint64, hot bool) *Segment {
	seg := &Segment{Type: "linear", Offset: strconv.FormatUint(offset, 10), Size: "dynamic"}
	if size != nil {
		seg.Size = strconv.FormatUint(*size, 10)
	}
	if crypt {
		seg.Type = "crypt"
		// crypt_get_iv_offset is 0 for LUKS2.
		seg.IVTweak = strconv.FormatUint(logical/SectorSize, 10)
		if cipher != nil {
			seg.Encryption, seg.SectorSize = cipher.Encryption, cipher.SectorSize
		}
	} else {
		seg.absent = segmentMemberIVTweak | segmentMemberEncryption | segmentMemberSectorSize
	}
	if hot {
		seg.unknown = unknownFields{"flags": []byte(`["` + SegmentFlagInReencryption + `"]`)}
	}
	return seg
}

// cloneSegment copies a segment and its carried members.
func cloneSegment(seg *Segment) *Segment {
	if seg == nil {
		return nil
	}
	c := *seg
	if seg.unknown != nil {
		c.unknown = make(unknownFields, len(seg.unknown))
		for k, v := range seg.unknown {
			c.unknown[k] = slices.Clone(v)
		}
	}
	return &c
}

// removeSegmentFlag mirrors json_segment_remove_flag: an emptied flags
// array is dropped.
func removeSegmentFlag(seg *Segment, flag string) {
	flags, err := segmentFlags("", seg)
	if err != nil || flags == nil {
		return
	}
	flags = slices.DeleteFunc(flags, func(f string) bool { return f == flag })
	if len(flags) == 0 {
		delete(seg.unknown, "flags")
		return
	}
	raw, err := MarshalCanonicalJSON(flags)
	if err == nil {
		seg.unknown["flags"] = raw
	}
}

// ReencryptState returns the online reencryption the header records. ok is
// false, with no error, when the header declares no online-reencrypt
// requirement. A header that declares one but whose state cannot be resolved
// unambiguously is an error: ErrInvalidKeyslot for the reencrypt keyslot,
// ErrInvalidHeader otherwise.
func (m *Metadata) ReencryptState() (*ReencryptState, bool, error) {
	flag, ok := m.onlineReencryptRequirement()
	if !ok {
		return nil, false, nil
	}
	version, err := reencryptVersion(flag)
	if err != nil {
		return nil, true, err
	}
	state := &ReencryptState{Requirement: flag, Version: version}

	for _, id := range sortedNumericIDs(m.Keyslots) {
		if k := m.Keyslots[id]; k != nil && k.Type == "reencrypt" {
			if state.KeyslotID != "" {
				return nil, true, headerStructureError("the header carries more than one reencrypt keyslot")
			}
			state.KeyslotID = id
		}
	}
	if state.KeyslotID == "" {
		return nil, true, headerStructureError("the header requires an online reencryption but carries no reencrypt keyslot")
	}
	if state.Keyslot, err = reencryptView(fmt.Sprintf("keyslot %q", state.KeyslotID), m.Keyslots[state.KeyslotID]); err != nil {
		return nil, true, err
	}

	state.BackupPrevious = segmentByFlag(m, SegmentFlagBackupPrevious)
	state.BackupFinal = segmentByFlag(m, SegmentFlagBackupFinal)
	state.BackupMoved = segmentByFlag(m, SegmentFlagBackupMoved)
	if state.BackupPrevious == "" || state.BackupFinal == "" {
		return nil, true, headerStructureError("the header is in online reencryption but lacks its backup-final or backup-previous segment")
	}
	for _, id := range sortedNumericIDs(m.Segments) {
		flags, _ := segmentFlags(id, m.Segments[id])
		if slices.Contains(flags, SegmentFlagInReencryption) && !hasFlagPrefix(flags, "backup-") {
			state.InReencryption = append(state.InReencryption, id)
		}
	}

	if state.OldDigest, state.NewDigest, err = reencryptDigests(m, state.BackupPrevious, state.BackupFinal, state.Keyslot.Mode); err != nil {
		return nil, true, err
	}
	// Which side carries a key follows from the mode: encrypt starts from
	// plaintext, decrypt ends in it (reencrypt_load: digest_old/new < 0 only
	// for those modes).
	needOld := state.Keyslot.Mode != ReencryptModeEncrypt
	needNew := state.Keyslot.Mode != ReencryptModeDecrypt
	if needOld && state.OldDigest == "" {
		return nil, true, headerStructureError("no digest names the backup-previous segment %s, so the %s reencryption has no old volume key", state.BackupPrevious, state.Keyslot.Mode)
	}
	if needNew && state.NewDigest == "" {
		return nil, true, headerStructureError("no digest names the backup-final segment %s, so the %s reencryption has no new volume key", state.BackupFinal, state.Keyslot.Mode)
	}

	for _, id := range sortedNumericIDs(m.Digests) {
		if d := m.Digests[id]; d != nil && slices.Contains(d.Keyslots, state.KeyslotID) {
			state.VerificationDigest = id
			break
		}
	}
	return state, true, nil
}
