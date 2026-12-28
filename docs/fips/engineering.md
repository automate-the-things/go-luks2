# FIPS 140-3 — engineering

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

## Exported surface

### `*Volume` (`pkg/luks2`)

```go
type MigrateParams struct { KeepNonApproved bool; KDF KDFParams }
type Migration struct { Keyslot int; KeyslotAdded bool; MigratedDigests, RemovedKeyslots, RetainedNonApproved []int; Complete bool }
func (v *Volume) MigrateToFIPS(ctx context.Context, pass enclave.ByteAccess, p MigrateParams) (*Migration, error)
type NonApprovedKDF struct { ID int; Type, Hash, Reason string }
func (k NonApprovedKDF) String() string
type FIPSMigrationStage uint8 // StagePreflight, StageVerify, StageWrite, StageRemove, StageVerifyWritten
func (e *FIPSMigrationError) MigrationStage() FIPSMigrationStage
```

`(*FIPSMigrationError).MigrationStage()` gives the coarse phase in which a
migration stopped, so a caller can switch on it without matching the
`Stage` string. Ten `Stage` strings fold onto five phases:

| `Stage` | `MigrationStage()` |
|---|---|
| `"precondition"`, `"sync"` | `StagePreflight` |
| `"unlock"`, `"plan"`, `"verify"` | `StageVerify` |
| `"reconcile header copies"`, `"add keyslot"`, `"migrate digest"` | `StageWrite` |
| `"remove keyslot"` | `StageRemove` |
| `"final check"` | `StageVerifyWritten` |

`StageVerify` covers the checks that bracket the writes on both sides:
unlocking and planning before them, and the opens that prove the result
after them. A `Stage` that `MigrateToFIPS` never sets, which is possible
only for an error a caller built, maps to `StagePreflight`, which implies
nothing was written.

`DefaultKDFType()` applies when `Format`/`AddKeyslot`/`AddRecoveryKey` are
given no KDF type; it returns `KDFPBKDF2` in FIPS mode and `KDFArgon2id`
otherwise, with the hash in `KDFParams.Hash`. `DefaultKDFSpec()` is a different
thing: it returns the package's internal combined spelling (`pbkdf2-sha512` or
`argon2id`), not a string form of the public type. `ChangeKeyslot` with a zero
`KDF` does not apply the default; it keeps the slot's existing KDF.
`(KDFParams).Validate()` is the pre-flight check, including FIPS approval →
`ErrFIPSNotApproved`; it accepts an empty `Type` or one of the three public
types, and refuses any other with `ErrUnsupported`. It judges by
the process's mode; the `Volume` methods that take a `KDFParams` run the same
check against the volume's policy ([architecture.md](architecture.md#component-boundaries)).
`MigratedDigests`/`RemovedKeyslots`/`RetainedNonApproved` are `[]int`
(canonical keyslot/digest ids).

`make api-diff` holds this surface to the per-identifier dispositions in
`test/tools/apidump/baseline/disposition-luks2.tsv`: it fails if `pkg/luks2`
exports a free function `MigrateToFIPS`, or `FIPSMigrationOptions`,
`FIPSMigrationResult` or `IsFIPSCompliantKDF`. The import is the
`(*Volume).MigrateToFIPS` method with `MigrateParams` and `Migration`, and
the pre-flight check is `(KDFParams).Validate()`.

## Invariants

- The FIPS mode (the volume's `volumeSys.fipsMode`, or `fips.Probe()` where no
  volume policy applies) is consulted before any derivation
  that could run Argon2 or SHA-1, not only at the public entry point, so a
  foreign header cannot make a FIPS process run either
  ([architecture.md](architecture.md#the-problem-and-the-shape-chosen)).
- `MigrateToFIPS` refuses a `MigrateParams.KDF` naming Argon2 (`KDFArgon2id`,
  `KDFArgon2i`, or a non-zero `Time`, `MemoryKiB` or `Parallel`) before
  anything is written, as a `*FIPSMigrationError` at stage `precondition`
  wrapping `ErrFIPSNotApproved` and naming the field; it never drops it
  silently.
- `MigrateToFIPS` removes nothing before its verify step (stage 5 in
  [architecture.md](architecture.md#data-flow-importing-a-volume-migratetofips))
  passes; every intermediate state still opens with the original passphrase.
- SHA-1 is never written by any code path, in or out of FIPS mode
  ([architecture.md](architecture.md#sha-1)). In FIPS mode the refusal
  matches `ErrFIPSNotApproved`, from `KDFParams.Validate` and from every write
  path; outside it, `ErrInvalidArgument`.

## Approved KDFs

| `KDFParams.Type` and `Hash` | FIPS-approved | Notes |
|---|---|---|
| `KDFPBKDF2` with `SHA256`, `SHA384` or `SHA512` | true | SHA-256 when `Hash` is zero; SHA-512 when the type was defaulted in FIPS mode |
| `KDFPBKDF2` with SHA-1 | false | Never written; `Validate` refuses it, with `ErrFIPSNotApproved` in FIPS mode and `ErrInvalidArgument` outside it; read from old headers outside FIPS mode only |
| `KDFArgon2i`, `KDFArgon2id` | false | Refused in FIPS mode; `KDFArgon2id` is the default otherwise |

The combined `pbkdf2-sha*` spellings are internal aliases, not public types.

`DefaultKDFType()` applies when `Format`, `AddKeyslot` or `AddRecoveryKey` is
given no KDF type; `ChangeKeyslot` with a zero `KDF` keeps the slot's existing
KDF instead. The FIPS default is calibrated to
`KDFParams.IterTime` (2000 ms by default) and, for a caller's passphrase, never
below 210,000 iterations whatever the budget; a generated recovery key's floor
is 1,000 iterations (`kdf.MinPBKDF2Iterations`), since the key is 256 random bits. A caller that names no type but sets an
Argon2 cost gets `argon2id`, which FIPS mode refuses.

## Error semantics

| Error | Meaning |
|---|---|
| `ErrFIPSNotApproved` | A derivation would use Argon2 or SHA-1 in FIPS mode; `KDFParams.Validate` or a write path was given Argon2 or a SHA-1 PBKDF2 in FIPS mode; a new keyslot area names AES-CBC or a key that is not 256 or 512 bits in FIPS mode, which matches `ErrUnsupported` too; `aead` integrity is asked for in FIPS mode; or the data cipher of a rotation is `aes-cbc-essiv:sha256` in FIPS mode, which matches `ErrUnsupported` too |
| `*FIPSImportRequiredError` / `ErrFIPSImportRequired` | Every keyslot that could not be tried was refused only for non-approval; the volume is intact and `MigrateToFIPS` would open it. `FIPSImportRequiredError.Unwrap` reports both `ErrFIPSImportRequired` and `ErrFIPSNotApproved` |
| `*FIPSMigrationError` | A migration stage failed; names the stage and the state left behind. Calling `MigrateToFIPS` from a FIPS process, or with a passphrase whose key matches no digest binding every data segment, is reported this way, at `Stage` `precondition` and `Stage` `unlock` respectively. `FIPSMigrationError.Unwrap` reports `ErrFIPSMigration` for every stage, and the stage's own cause |
| `ErrDeviceCacheStale` | The page-cache and `O_DIRECT` reads of the header disagree at the start of a run |
| `ErrUnsupported` | The device stack cannot be read with `O_DIRECT` and is not tmpfs/ramfs; a device-mapper, md or partition stack sits on a buffered loop device (`pkg/luks2/medium.go`); or `MigrateParams.KDF.Hash` is not an approved SHA-2 hash |
| `ErrKeyslotAreaOverlap` | A keyslot area is not confined to the keyslots area, clear of the data segment |

When every keyslot that could not be tried was refused only because its KDF,
or the KDF of every digest attesting it, is not approved, unlock returns
`*FIPSImportRequiredError` instead of `ErrKeyslotNotFound`/`ErrInvalidHeader`.
If any keyslot also failed for another reason, that failure is reported
instead. Damage is not reported as a FIPS refusal: the refusal is returned
only when re-screening with approved stand-ins shows the policy is the only
obstacle; a malformed SHA-1 digest is `ErrInvalidHeader`, and so is any
keyslot one of whose attesting digests is malformed, even beside a short-salt
digest strict mode refuses. A malformed digest no tried keyslot consults --
one covering no keyslot, or binding no data segment -- is `ErrInvalidHeader`
too. `MigrateToFIPS` refuses such a volume at the plan stage with the same
`ErrInvalidHeader`, writing nothing.

### Edge cases

Approved means what strict FIPS mode will run. Under `fips140=only`,
`crypto/pbkdf2` also refuses a salt under 128 bits and an output under
112 bits. A PBKDF2 keyslot or digest below either is treated like Argon2, and
`NonApprovedKDF.Reason` names the parameter. Such a keyslot or digest passes
the pre-derivation screen, whose names are approved, and is refused at
derivation; unlock still reports it as `*FIPSImportRequiredError`, not as
`ErrInvalidHeader`.

Argon2 digests from other writers (`time`, `memory`, `cpus` members, bounded
like keyslot KDFs) are evaluated outside FIPS mode and rewritten as PBKDF2 by
the import. In FIPS mode they are refused with `*FIPSImportRequiredError`.

## Persistence

`MigrateToFIPS` writes keyslots and digests using the same schema as any
other keyslot/digest write ([header/architecture.md](../header/architecture.md));
nothing about the on-disk shape is FIPS-specific. The crash-safety properties
(durable write order, torn-primary refusal, cache-staleness check) are listed
in [architecture.md](architecture.md#interrupted-imports).

## Authenticated segments (integrity)

`internal/integrity` holds the closed set of segment `encryption` and
`integrity.type` combinations this module supports, with the sizes cryptsetup
uses for each (`crypt_parse_integrity_mode` in its `lib/utils_crypt.c`):

| Encryption | Integrity | Cipher key | Integrity key | Tag | FIPS mode |
|---|---|---|---|---|---|
| `aes-xts-plain64` | `hmac(sha256)` (default) | 32 or 64 | 32 | 32 | approved |
| `aes-xts-plain64` | `hmac(sha512)` | 32 or 64 | 64 | 64 | approved |
| `aes-gcm-random` | `aead` | 32 | none | 28 | refused |

Sizes are bytes. The volume key is the cipher key followed by the integrity
key, the authenc layout dm-crypt splits itself, so it stays one locked buffer;
cryptsetup's 64- and 96-byte `hmac-sha256` volume keys are 32+32 and 64+32.
`aes-gcm-random` with `aead` is refused in FIPS mode with
`fips.ErrNotApproved`: random-IV AES-GCM under one key across every sector of
a disk exceeds the SP 800-38D invocation bound for random IVs. It is not
silently replaced. Anything else -- `crc32c`, `crc32`, `xxhash64`, `poly1305`,
`none`, a journal other than `none` -- is `ErrUnsupported` in either mode.

Both refusals happen at unlock, before the KDF runs and before any
device-mapper call: `Volume.Unlock` selects the segment through
`integrity.FromSegment` under the volume's FIPS mode, and the error keeps
its kind (`fips.ErrNotApproved` or `ErrUnsupported`). The volume key size the
bound keyslot records must equal the combination's, and `Volume.Target`
checks the derived key again before it fills `Target.Integrity`. Keyslot
screening admits the integrity volume key sizes (32, 64, 96, 128) beside the
AES data-cipher sizes only when every segment the keyslot is bound to has
integrity; any other size is still refused.

Format applies the same selection to `FormatParams.Integrity`:
`FormatParams.Validate` runs `integrity.Select` with the cipher, the cipher
key size and the FIPS mode, so an unknown combination is `ErrUnsupported` and
`aead` in FIPS mode is `fips.ErrNotApproved`, both before the device is
opened. In a program that does not import `pkg/dmcrypt`, which writes the
authenticated data area, a supported combination is `ErrUnsupported` too, from
`Validate` and from `Format`, and nothing is written. By default the keyslot area key of an authenticated volume is 512 bits
(AES-256 XTS), as cryptsetup writes it, whatever the combined volume key
size; an explicit `KeyslotKeySize`, or a CBC `KeyslotCipher` (256 bits by
default, refused in FIPS mode), decides it instead.

## Test strategy

CI's `FIPS` job (`.github/workflows/ci.yml`, full tier: every push to `main`,
every merge-queue run, a `workflow_dispatch` on `main` or `ci/deps-bump` and a pull request
labeled `ci:full`; a docs-only change skips it; gated by `CI Gate`) runs
`make test-fips-mode`. That target sets `GODEBUG=fips140=only` and, once
under `GOFIPS140=v1.26.0` and once under `GOFIPS140=latest`, builds `./...`,
runs the cross-process import tests below, and runs `go test ./...`; a failure
under either version fails the target. `v1.26.0` is the pinned module version
and `latest` is the module source in the Go toolchain; `FIPS_MODULES` in the
`Makefile` names both. Built on the Go Cryptographic Module v1.26.0, NIST
certificate 5581, run in its approved mode.
`fips140=only` is used because `on` still
lets non-approved algorithms run.

`TestMigrateToFIPSEveryCrashStateStillOpens`,
`TestMigrateToFIPSFailingAtEachWriteLeavesAnOpenableVolume` and
`TestMigrateToFIPSResumedAfterACrashKeepsAWayIn` cover interruption.
`TestFIPSImportOfACryptsetupArgon2idVolume`,
`TestFIPSImportOfACryptsetupVolumeWithShortSalts` and
`TestFIPSImportOfACryptsetupVolumeWithAnUnboundKey` migrate a cryptsetup
volume in a `fips140=off` child and open it in a `fips140=only` child;
`TestFIPSImportOfSHA1AFVolumes` (`pkg/luks2/sha1af_test.go`) migrates SHA-1
anti-forensic volumes and checks that cryptsetup and a `fips140=only` process
both open the result. On the
kernel, `TestFIPSImportOfADefaultCryptsetupVolumeMapsTheSameData` checks that
the migrated mapping reads the same plaintext as cryptsetup's — part of
[cryptsetup-interop/engineering.md](../cryptsetup-interop/engineering.md).

## Observability

No logging; every failure above is a typed, returned error.
