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
		if err != nil || size < SectorSize || size&(size-1) != 0 {
			return view, reencryptKeyslotError(label, "declares checksum sector_size %s; it must be a power of two of at least %d", raw, SectorSize)
		}
		view.Hash, view.SectorSize = hash, uint32(size) // #nosec G115 -- parsed as 32 bits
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
	version, err := strconv.Atoi(flag[len("online-reencrypt-v"):])
	if err != nil || version < 1 {
		return 0, headerStructureError("requirement %q does not name a reencryption version", flag)
	}
	return version, nil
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
