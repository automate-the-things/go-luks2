# Header — engineering

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

## Exported surface

### `*Volume`/`*Header` (`pkg/luks2`)

```go
type Header struct{ /* unexported */ }
func (v *Volume) Header(ctx context.Context) (*Header, error)
func (v *Volume) SecondaryHeader(ctx context.Context) (*Header, error)
func (v *Volume) RestorePrimaryHeader(ctx context.Context) error
func (v *Volume) ReplacePrimaryHeader(ctx context.Context) error // unconditional
func (h *Header) UUID() string
func (h *Header) Label() string
func (h *Header) Subsystem() string
func (h *Header) SequenceID() uint64
func (h *Header) Size() int64
func (h *Header) Offset() int64 // 0 for the primary copy, the header area size for the secondary
func (h *Header) Keyslots() []KeyslotInfo
func (h *Header) Segments() []Segment
func (h *Header) Tokens() map[int]Token
func (h *Header) Requirements() []string
func (h *Header) Dropped() []DroppedEntry
func (h *Header) MarshalJSON() ([]byte, error)
type Segment struct { ID int; Type string; Offset, Size int64; Encryption string; SectorSize int; IVTweak uint64 }
const SizeDynamic int64 = -1
type DroppedEntry struct{ Kind, ID string }
func (e DroppedEntry) String() string
```

`(*Volume).Header(ctx)` returns the current copy (the primary, or the
secondary when the primary is damaged or older), `ErrNotLUKS2` when the
device is LUKS1 and `ErrInvalidHeader` when neither copy is a valid header;
the accessors above are the header summary. The on-disk model and codec
this is built on, `internal/header`, is unchanged by this layer
([architecture.md](architecture.md#component-boundaries)).

No free function reads or writes a header by device path. `make api-diff`
holds this surface to its disposition baseline
(`test/tools/apidump/baseline/disposition-luks2.tsv`), where the path-taking
`ReadHeader`, `ReadSecondaryHeader` and `RestorePrimaryHeader` are renamed to
the `*Volume` methods above and `WriteHeader`/`CreateBinaryHeader` are
unexported into `internal/header`.

## Invariants

- A header write syncs the primary, then writes and syncs the
  secondary, so a crash tears at most one copy. `sequence_id` advances on
  every keyslot or token change.
- Every write applies the full structural validator first, with these
  exceptions. `RestorePrimaryHeader`, `ReplacePrimaryHeader` and stale-copy
  repair apply only the header-wide rules. Reencryption init and checkpoint
  headers apply the header-wide rules too (`writeReencryptHeader` calls
  `ValidateHeaderWideStructure` after encoding, before the first write);
  only the requirement check is bypassed.
- `(*Volume).SecondaryHeader`/`RestorePrimaryHeader` never read or derive
  against the data segment; the import/migration code that shares this
  invariant is [fips/engineering.md](../fips/engineering.md).
- Unknown JSON members round-trip exactly (byte-identical values, including
  non-canonical number spellings) through every object in every rewrite, the
  top-level one included. The members this library models win over a carried
  one of the same name, and the kept bytes count against the JSON area; see [architecture.md](architecture.md#encoding).

## Online-reencryption metadata

`internal/header/reencrypt.go` models what cryptsetup 2.7 leaves in the header
during an online reencryption. Nothing is added to `Keyslot` or
`KeyslotArea`: the members are read from the unmodelled-member passthrough,
so a rewrite still gives them back byte for byte. Each rule below follows the
cryptsetup function that enforces it.

| Rule | Error | cryptsetup |
|---|---|---|
| A `reencrypt` keyslot has `key_size` 1 | `ErrInvalidKeyslot` | `reenc_keyslot_validate` |
| `mode` is `reencrypt`, `encrypt` or `decrypt`; `direction` is `forward` or `backward` | `ErrInvalidKeyslot` | `reenc_keyslot_validate` |
| The area type is `none`, `checksum`, `journal`, `datashift`, `datashift-checksum` or `datashift-journal` | `ErrInvalidKeyslot` | `reenc_keyslot_load_resilience` |
| A `checksum` or `datashift-checksum` area has a string `hash` and an integer `sector_size`, a power of two of at least 512 | `ErrInvalidKeyslot` | `reenc_keyslot_validate` |
| A `datashift*` area has `shift_size`, a non-zero decimal string that is a multiple of 512 | `ErrInvalidKeyslot` | `reenc_keyslot_validate` |
| The old digest is the one naming the `backup-previous` segment, the new digest the one naming `backup-final`; neither segment may be named by two digests, and in `reencrypt` mode old and new are different digests | `ErrInvalidHeader`, on read | `LUKS2_reencrypt_digest_old`, `LUKS2_reencrypt_digest_new` |
| `encrypt` has no old digest and `decrypt` no new one; any other missing digest is reported by `ReencryptState`, not on read | `ErrInvalidHeader` | `LUKS2_reencrypt_digest_old`, `LUKS2_reencrypt_digest_new` |
| The verification digest is the one naming the reencrypt keyslot (requirement v2 and later) | — | `LUKS2_keyslot_reencrypt_digest_create` |
| `online-reencrypt` is version 1, `online-reencrypt-vN` version N | `ErrInvalidHeader` | `LUKS2_config_get_reencrypt_version` |

`ValidateKeyslot` applies the keyslot rules, after the area bounds every
keyslot type shares. The read path applies the ambiguous-digest rule as a
header-wide structure check (`validateReencryptDigestsStructure` in
`ValidateHeaderWideStructure`), so a read refuses ambiguous digests, which
cryptsetup resolves by digest-id order. `Metadata.ReencryptState` returns `ok == false` when no
reencryption requirement is declared. The normal write path and unlock refuse
a header that declares the requirement with `ErrUnsupportedRequirement`. The
one writer that may write it is the key rotation of `(*Volume).Reencrypt` and
`(*Volume).ResumeReencrypt` (`writeReencryptHeader` in
`pkg/luks2/reencrypt.go`, through `EncodeMetadataIgnoringRequirements`).

### Segment member presence

cryptsetup writes a `linear` segment with `type`, `offset`, `size` and any
`flags`, and no `iv_tweak`, `encryption` or `sector_size`
(`json_segment_create_linear`). A `hw-opal` segment, which only the drive
encrypts, has none of the three either. `Segment` records, in an unexported
field, which of them a segment of another type than `crypt` or
`hw-opal-crypt` was read without, and re-encodes it with exactly the members
it was read with. `crypt` and `hw-opal-crypt` segments always write all three.
A segment whose type changes to one of those writes them all.

### Progress and checkpoints

`ReencryptState.Progress` and `ReencryptSegmentsAt` work in logical data
offsets: each regular (non-backup) segment starts where the one before it
ends. Each rule follows a function in cryptsetup's `luks2_reencrypt.c`.

| Rule | Error | cryptsetup |
|---|---|---|
| The hot zone is the segment flagged `in-reencryption`, at its offset less the new data offset (the `backup-final` segment's offset); at most one is hot | `ErrInvalidHeader` | `reencrypt_offset`, `LUKS2_reencrypt_data_offset` |
| With no hot zone and no moved segment, a forward run has one segment, or two whose first is done; a backward run one, or two whose second is done; more is refused | `ErrInvalidHeader` | `reencrypt_offset_forward`, `reencrypt_offset_backward` |
| A lone segment is done when it is on the final side: crypt for `encrypt`, linear for `decrypt`, named by the new digest for `reencrypt` | — | `reencrypt_assign_segments` |
| With a moved segment, linear segments are the old side of an encryption | — | `reencrypt_offset_backward_moved` |
| The table is fixed-length when no regular segment is `dynamic`; the data size is then the recorded one | `ErrInvalidHeader` | `LUKS2_get_data_size` |
| A zone is aligned to the larger sector size of the two sides (linear counts as 512) or the checksum block, except the last zone's end at the device end | `ErrInvalidHeader` | `reencrypt_get_alignment` |
| A zone lies within the data and never steps back over data done | `ErrInvalidHeader` | `reencrypt_offset`, `reencrypt_next_hotzone` |
| The hot table: done part, hot segment, remaining part | — | `reencrypt_make_hot_segments_forward`, `reencrypt_make_hot_segments_backward` |
| The table between zones: done part and remaining part; a backward run cuts segment 0 short for its old part | — | `reencrypt_make_post_segments_forward`, `reencrypt_make_post_segments_backward` |
| New, old and hot segments: crypt in the new or old cipher and sector size, iv_tweak the logical offset in 512-byte sectors, or linear | — | `reencrypt_make_segment_new`, `reencrypt_make_segment_old`, `reencrypt_make_segment_reencrypt` |
| An encryption whose data shift moved a segment shrinks the last linear segment under the hot zone; between zones the table is known only at the run's own boundary | `ErrInvalidHeader` | `reencrypt_make_hot_segments_encrypt_shift`, `_enc_create_segments_shift_after` |
| Backup segments follow at the first free ids: previous, final, moved | — | `reencrypt_assign_segments_simple` |

`ReencryptSegmentsAt` takes the data size cryptsetup reads from the device
(`rh->device_size`), since a dynamic table does not record it. It assigns no
digests, and a moved segment outside a backward encryption is not modeled
(`ErrInvalidArgument`). The device's own block size, which
`reencrypt_get_alignment` also takes, is not known from the header.

### Digest assignment at a checkpoint

`ReencryptCheckpoint(m, s, offset, length, dataSize)` returns a deep copy of
the header with the `ReencryptSegmentsAt` table. It rewrites each digest's
`segments` list as cryptsetup does and keeps digest ids, keyslot lists and
unmodeled members. The input header is never changed. It takes the same data
size argument as `ReencryptSegmentsAt`.

| Rule | Error | cryptsetup |
|---|---|---|
| Every digest's segment list is cleared first | — | `LUKS2_digest_segment_assign(CRYPT_ANY_SEGMENT, CRYPT_ANY_DIGEST, 0)` |
| A digest is named once per segment; an absent digest is skipped | — | `LUKS2_digest_segment_assign` |
| Encrypt and decrypt: every `crypt` segment, in id order, goes to the new digest (encrypt) or the old digest (decrypt) | — | `reencrypt_assign_segments_simple` |
| Reencrypt: the hot segment goes to the new digest and then the old one. Each regular segment goes to its side: new before the hot zone in a forward run and after it in a backward run | — | `reencrypt_assign_segments` |
| Then `backup-previous` goes to the old digest and `backup-final` to the new one, each only when it is `crypt` | — | `reencrypt_add_backup_segment` |
| A state whose old (reencrypt, decrypt) or new (reencrypt, encrypt) digest is missing is refused | `ErrInvalidHeader` | `LUKS2_reencrypt_digest_old`, `LUKS2_reencrypt_digest_new` |

cryptsetup assigns a lone post-checkpoint segment by the rule
`forward || scount == 1 ? new : old`. The side rule above gives the same
answer for every table cryptsetup writes.

### Init

`ReencryptInit(m, p)` returns a deep copy of the header with what
`reencrypt_init` adds. The caller supplies the digest values in
`ReencryptInitParams`: nothing here computes a digest or handles a key.
`(*Volume).Reencrypt` writes the result (`reencryptStart` in
`pkg/luks2/reencrypt.go`).

| Rule | Error | cryptsetup |
|---|---|---|
| A header already in reencryption (requirement, `reencrypt` keyslot, or a backup or `in-reencryption` segment), or one with no segment, is refused | `ErrInvalidHeader` | `reencrypt_init`, `LUKS2_reencrypt_status` |
| Reencrypt and decrypt need a digest on the default segment, the old digest | `ErrInvalidHeader` | `LUKS2_digest_by_segment(CRYPT_DEFAULT_SEGMENT)` |
| The reencrypt keyslot takes the first free id | `ErrInvalidHeader` when none | `LUKS2_keyslot_find_empty` |
| Plain `datashift` takes the first gap of `roundup(1 × 4000, 4096)` bytes; every other resilience takes the largest gap, the first one on ties | `ErrInvalidHeader` when none | `LUKS2_keyslot_reencrypt_allocate`, `LUKS2_find_area_gap`, `LUKS2_find_area_max_gap` |
| The keyslot is `reencrypt`, `key_size` 1, priority 0, with `mode` and `direction`; its area carries `hash` and `sector_size` (checksum) or `shift_size` (datashift) | `ErrInvalidArgument` when `reencryptView` refuses it | `reenc_keyslot_alloc`, `reenc_keyslot_store_data` |
| Backups take ids from one past the largest: moved (a copy of segment 0, only when moving the first segment), previous, final | — | `reencrypt_make_backup_segments`, `LUKS2_segment_first_unused_id` |
| `backup-previous` is a copy of the default segment. In encrypt mode it is instead linear over the data size (dynamic when a segment is dynamic), at the data offset, or at 0 when moving the first segment | — | `reencrypt_make_backup_segments`, `LUKS2_get_data_size` |
| `backup-final` is crypt in the new cipher (linear for decrypt), dynamic, at the data offset. Outside encrypt mode, a forward run moves it down by the shift and a backward run up | `ErrInvalidHeader` when the shift passes the offset | `reencrypt_make_backup_segments`, `modify_offset` |
| The data offset is the smallest segment offset | — | `LUKS2_get_data_offset` |
| A forward data shift on an attached header sets `keyslots_size` to the new data offset less both header copies, capped and aligned down to 4096; the keyslot area is allocated after | `ErrInvalidHeader` | `LUKS2_set_keyslots_size` |
| The new digest names `backup-final`; the verification digest (version 2 on) names the reencrypt keyslot and no segment | `ErrInvalidArgument` for a missing, shared or taken id | `reencrypt_init`, `LUKS2_keyslot_reencrypt_digest_create` |
| The requirement `online-reencrypt` (version 1) or `online-reencrypt-vN` is appended to `mandatory` | — | `LUKS2_config_set_requirement_version` |
| Moving the first segment is refused outside a backward encryption | `ErrInvalidArgument` | `reencrypt_init` |

The init test strips the reencryption metadata from each `--init-only`
fixture and checks that `ReencryptInit` rebuilds it byte for byte.

## Error semantics

| Error | Meaning |
|---|---|
| `ErrInvalidHeader` | A rule about the header as a whole failed (magic, checksum, structure, a member named twice) |
| `ErrInvalidArgument` | `FormatParams.MetadataSize` is neither zero nor a power of two from 16 KiB to 4 MiB (`validateMetadataSize`); on a restore, the path is neither a regular file nor a device |
| `ErrNotLUKS2` | The primary header names a LUKS version other than 2, such as LUKS1. `SecondaryHeader` and both restore methods return `ErrInvalidHeader` for such a device, because it has no secondary copy |
| `ErrUnsupported` | The checksum algorithm field names anything but `sha256`; on unlock, a header with other than one segment, or a segment on dm-integrity that is not a supported combination for its volume key size; on reencryption, a mode other than `reencrypt`, a direction other than `forward`, a resilience other than `checksum`, `journal` or `none`, a checksum hash other than `sha256`, `sha384` or `sha512`, a data cipher other than `aes-xts-plain64` or `aes-cbc-essiv:sha256`, or a segment with integrity (`checkReencryptSupported`, `reencryptSideOf` in `pkg/luks2/reencrypt.go`) |
| `ErrUnsupportedRequirement` | A write or unlock met a mandatory requirement this library does not implement |
| `ErrPrimaryHeaderCurrent` | `RestorePrimaryHeader` would roll the volume back; use `ReplacePrimaryHeader` deliberately |
| `ErrNoSpace` | The metadata, encoded again, does not fit in the header area, on a restore as on any other header write; nothing is written |
| `ErrDeviceInUse` | A restore could not claim the block device exclusively: it is mounted, mapped or held open exclusively; nothing is written |
| `ErrReadOnly` | A restore on a volume opened with `WithReadOnly` |
| `ErrClosed` | A header method on a closed `*Volume` |
| `ErrDeviceChanged` | Not returned by the header operations: a claim re-opens the locked descriptor itself, not the path, so a re-pointed path cannot reach it; the sentinel stays exported for `errors.Is` |
| `LockTimeoutError` | The device's lock was held in a conflicting mode (a writer against a read, or anyone against a write) for the lock wait, `DefaultLockWait` unless `WithLockWait` sets another |

`ErrInvalidHeader`, `ErrInvalidArgument`, `ErrInvalidCredential` and `ErrIO`
are module-wide kinds (`internal/errs`, re-exported by value), and
`ErrUnsupported` is `internal/device`'s, re-exported the same way. The
specific sentinels that were folded into them are listed in
[volumes/engineering.md](../volumes/engineering.md#error-semantics).

## Configuration

`FormatParams.MetadataSize` is the only header-shape knob: 16 KiB to 4 MiB,
power of two; zero is 16 KiB. Everything else about the binary/JSON layout is fixed by the
specification and not configurable.

## Persistence

This file *is* the persistence contract: layout, binary header fields, JSON
object shapes and the encoding rules in
[architecture.md](architecture.md#layout) through
[architecture.md](architecture.md#encoding). There is no separate migration
rule beyond "a header this library writes must open in cryptsetup and the
reverse" ([cryptsetup-interop](../cryptsetup-interop/engineering.md)).

## Test strategy

`internal/header` has its own unit suite (structural validator table, JSON
passthrough/unknown-members, requirements, canonical JSON; `validation_test.go`,
`unknownfields_test.go`, `requirements_test.go`, `canonicaljson_test.go`;
`reencrypt_test.go` reads mid-reencryption headers written by cryptsetup
2.7 for each mode and resilience type),
with a 90% floor
(`coverage-floors.txt`). Device-level and cryptsetup-conformance tests
(`TestCanonicalJSONReencodesCryptsetupsHeaderByteForByte`,
`TestFormattedBinaryHeaderMatchesCryptsetup`) live in `pkg/luks2`, and are also exercised by the compatibility matrix's `format*` and
`header*` rows
([cryptsetup-interop/engineering.md](../cryptsetup-interop/engineering.md)).

## Observability

No logging; every failure above is a typed, returned error.
