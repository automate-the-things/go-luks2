# cryptsetup interop — engineering

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 7e6cc9b1 and cryptsetup 2.7.5
> Conflicts with this document are defects. Fix them here first.

## The interop matrix

Each row is done by one tool and checked by the other; the tests are in
`test/integration/interop` unless a path is given.

| Operation | go-luks2 → cryptsetup | cryptsetup → go-luks2 | Test |
|---|---|---|---|
| Format, `isLuks`, `luksDump` | ✓ | ✓ | `TestCompatMatrix/format*`, `TestCompatLibraryFormats` |
| Open; data written through one tool's mapping, read through the other's | ✓ | ✓ | `TestCompatMatrix/open_and_data*`, every format row |
| Add key | ✓ | ✓ | `TestCompatMatrix/add_key*` |
| Remove key | ✓ | ✓ | `TestCompatMatrix/remove_key*` |
| Kill slot | ✓ | ✓ | `TestCompatMatrix/kill_slot*` |
| Change key | ✓ | ✓ | `TestCompatMatrix/change_key*` |
| Key files (binary, NUL, trailing newline) | ✓ | ✓ | `TestCompatMatrix/key_file*`, `test/integration/cli` `TestCLI_KeyFilesAreReadAsCryptsetupReadsThem` |
| Tokens: `systemd-tpm2`, `systemd-fido2` JSON, import and remove | ✓ | ✓ | `TestCompatMatrix/token*` |
| Header backup and restore (`luksHeaderBackup`/`luksHeaderRestore`; `(*Volume).RestorePrimaryHeader`) | ✓ | ✓ | `TestCompatMatrix/header*` |
| Wipe keyslot (`(*Volume).RemoveKeyslot`; `luksErase`) | ✓ | ✓ | `TestCompatMatrix/wipe_keyslot*` |
| Header-only wipe | ✓ | – | `test/integration/device` `TestHeaderOnlyWipeIsACryptoEraseOnTheMedium` |
| Recovery keys (printed key; `systemd-cryptenroll` form) | ✓ | ✓ | `TestCompatMatrix/recovery_key*`, `test/integration/cli` `TestCLI_FIPSModeCreateAndRecoveryAddOpenWithCryptsetup` |
| FIPS import | ✓ | – | `TestFIPSImportOfADefaultCryptsetupVolumeMapsTheSameData` |
| FIPS migration of a PBKDF2-SHA1 digest, at the hash `MigrateParams.KDF` names | ✓ | – | `TestMigrationDigestParameter` |
| SHA-1 AF volumes (`--hash sha1`; LUKS1 converted), before and after FIPS import | ✓ | ✓ | `TestSHA1AFVolumesMapTheSameDataOnTheKernel` |
| Keyslot area cipher other than the default (`--keyslot-cipher`; `FormatParams.KeyslotCipher`) | ✓ | ✓ | `TestGoLUKS2KeyslotCipherOpensInCryptsetup`, `TestCryptsetupKeyslotCipherOpensInGoLUKS2` |
| Header copy choice: with one copy torn, both tools use the valid one | ✓ | ✓ | `TestHeaderCopyChoiceMatchesCryptsetup` |
| Reencryption: a finished rotation (`(*Volume).Reencrypt`) opens in cryptsetup | ✓ | – | `TestInteropOurRotationOpensInCryptsetup` |
| Reencryption resumed by the other tool (`(*Volume).ResumeReencrypt`; `cryptsetup reencrypt --resume-only`), after `--init-only`, a killed run or a canceled rotation; cryptsetup needs `cryptsetup repair` first when the run stopped inside a hot zone | ✓ | ✓ | `TestInteropCryptsetupResumesOurs`, `TestInteropWeOpenWhatCryptsetupFinished` (this library opens and reads the volume after cryptsetup finished this library's canceled rotation), `TestInteropResumeCryptsetupInitOnly`, `TestInteropResumeInterruptedCryptsetup` |
| Reencryption of a mounted volume, stopped by a crash (process killed, mappings gone) and finished by the other tool on the inactive volume; a run is not handed from one tool to the other while the filesystem is mounted | ✓ | ✓, except a checksum run stopped with its hot zone written in part, which is refused unchanged and left to cryptsetup | `test/integration/dmcrypt` `TestOnlineReencryptCrashFinishedByCryptsetup`, `TestOnlineReencryptCryptsetupCrashFinishedHere` |
| 32 keyslots: the other tool's full header opens; neither tool adds a 33rd (`ErrNoSpace` here) | ✓ | ✓ | `TestCompatOurMaximumKeyslotsOpenInCryptsetup`, `TestCompatCryptsetupsMaximumKeyslotsAndCostsAreNotRefused` |
| `--integrity` with an `integrity.key_size` that matches the integrity type (LUKS2 1.1.4; written by hand, cryptsetup 2.7.5 cannot): kept byte for byte by cryptsetup's rewrite; one that does not match is refused with `ErrUnsupported` | ✓ | ✓ | `TestCompatIntegrityKeySizeSurvivesBothTools`; the mismatch: `internal/integrity` `TestFromSegmentRefusals` |
| Detached header (`--header`): read, keyslots managed | – | ✓ | `TestCompatMatrix/detached_header*`, `pkg/luks2` `TestDetachedHeaderKeyslotsAreManageable` |
| Detached header: activation | – | refused | `test/integration/header` `TestADetachedHeaderIsNeverActivated` |
| Concurrent writers: keyslot add, change and remove, token set and remove, and primary-header replacement, each against a cryptsetup write | ✓ | ✓ | `pkg/luks2` `TestCryptsetupWaitsForEveryWritePath`, `TestEveryWritePathWaitsForCryptsetup` |

cryptsetup-formatted volumes go-luks2 opens, maps and adds keyslots to
(`TestCompatCryptsetupFormats`): `--pbkdf pbkdf2` with `--hash sha256` and
`sha512`, `argon2i`, `argon2id`, `--key-size 256` and `512`, `--sector-size
512` and `4096`, `--label`/`--subsystem`, `--luks2-metadata-size`/`--luks2-keyslots-size`
of `64k`/`1m` and `1m`/`8m`, `--keyslot-cipher aes-xts-plain`,
`aes-cbc-essiv:sha256` and `aes-cbc-plain64`, a 128-bit `aes-cbc-essiv:sha256`
data cipher, persistent `--allow-discards --perf-*` flags, and LUKS1
containers converted with `cryptsetup convert`.

Authenticated segments (`--integrity`) interoperate with `aes-xts-plain64`
and, for `aead`, with `aes-gcm-random`. A volume cryptsetup formatted with
`hmac(sha256)` (256- and 512-bit cipher keys), `hmac(sha512)` or `aead` with
`aes-gcm-random` unlocks and opens here as `<name>_dif` (dm-integrity) under `<name>`
(dm-crypt), with cryptsetup's tables
(`TestCompatIntegrityVolumeOpensOverDmIntegrity`). A volume go-luks2 formatted
with `FormatParams.Integrity` (or `luks2 create --integrity`) as
`hmac(sha256)` (256- and 512-bit cipher keys), `hmac(sha512)` or `aead` with
`aes-gcm-random` opens in cryptsetup with the same `dmsetup table` lines,
cryptsetup reads back what go-luks2 wrote and every other sector, and a byte
flipped on the medium, in the data or in the tag area, reads back as an I/O
error through cryptsetup's mapping and through go-luks2's own; a sector whose
tag is in another tag sector still reads
(`TestCompatOurIntegrityVolumeOpensInCryptsetup`). A
replayed older copy of data and tags is not detected
(`TestCompatIntegrityReplayIsNotDetected`). `aead` with `aes-gcm-random` is
refused in FIPS 140-3 mode (`internal/integrity/integrity.go`). The
format writes the superblock and zero pass as luksFormat does
(`INTEGRITY_format` in lib/integrity/integrity.c, `crypt_wipe_device` in
lib/setup.c); `--integrity-no-wipe` has no equivalent.

### Not opened here

Refused with a typed error and nothing written:

| Container | go-luks2 | Test |
|---|---|---|
| `inline-hw-tags` requirement (LUKS2 1.1.4; written by hand, cryptsetup 2.7.5 cannot) | Read with the flag kept; `Volume.Unlock` and `AddKeyslot`: `ErrUnsupportedRequirement` naming `inline-hw-tags`, device unchanged. cryptsetup 2.7.5 refuses it as an unknown requirement | `TestCompatInlineHWTagsIsKeptAndRefusedByBothTools` |
| Mid-reencryption (`cryptsetup reencrypt` or `(*Volume).Reencrypt` not finished) | `Volume.Unlock`: `ErrUnsupportedRequirement`; `(*Volume).ResumeReencrypt` finishes it (see the matrix) | `test/integration/dmcrypt` `TestAnInterruptedCryptsetupReencryptIsRefusedForActivation` |
| LUKS1 (convert it with `cryptsetup convert --type luks2`) | `ErrNotLUKS2` from `(*Volume).Header` | `pkg/luks2` `TestVolumeHeaderOnALUKS1VersionFailsWithErrNotLUKS2` |
| Keyslot ciphers other than AES XTS/CBC | `ErrUnsupported` | `pkg/luks2` `TestParseKeyslotAreaEncryption` |
| An integrity segment of a type other than `hmac(sha256)` or `hmac(sha512)` with `aes-xts-plain64`, or `aead` with `aes-gcm-random` (`crc32c`, `hmac(sha1)`, `cmac(aes)`, ...; `internal/integrity/integrity.go` table) | `Volume.Unlock`: `ErrUnsupported`, before any KDF runs; in FIPS 140-3 mode `aead` is `ErrFIPSNotApproved` | `pkg/luks2` `TestVolumeUnlockRefusesAnIntegritySegment` |
| A header whose digests multiply the key derivation of one unlock past the most a cryptsetup header can ask for (32 digests over 32 keyslots, written by hand) | `Volume.Unlock`: `ErrInvalidHeader`. cryptsetup 2.7.5 refuses it as not a valid LUKS device | `TestCompatAmplifiedDigestsAreRefusedByBothTools` |

## Metadata lock

For a block device both tools flock `/run/cryptsetup/L_<major>:<minor>`,
shared to read and exclusive to write. Measured, per state of the lock
directory (`TestCompatMetadataLockDirectoryStates`; "uid 1000" is a real
setuid child in the disk group):

| State | cryptsetup 2.7.5 | go-luks2 |
|---|---|---|
| Missing, creatable | creates it 0700, proceeds | same |
| Missing, not creatable (read-only `/run`) | every command, `isLuks` and `luksDump` included: exit 5, "Failed to acquire read lock" (`isLuks` silently) | every operation, `Header` and `Unlock` included: `ErrMetadataLockUnavailable`, header unchanged |
| A symlink | exit 5, "Locking aborted" | every operation: `ErrMetadataLockUnavailable`, nothing created through it |
| Root's 0700, caller uid 1000 | every command: exit 5 (`isLuks` silently) | every operation, `Header` and `Unlock` included: `ErrMetadataLockUnavailable` wrapping `EACCES` |
| 0770 group `disk`, caller uid 1000 | works | works |
| Lock file held exclusively | every command waits, with no timeout | `Header`, `Unlock` and writes wait 30 s, then `ErrLockContended` |
| Lock file held shared | reads proceed; writes wait, with no timeout | same; writes stop at 30 s |

The go-luks2 rows are measured, reads and writes alike: each step opens the
device with `Open` and calls the `Volume` method a caller would (`Header`,
`Unlock`, `AddKeyslot`, `RemoveKeyslot`, `SetToken`), so it takes the lock
that call takes. The test bounds the wait with `WithLockWait`; 30 s is
`DefaultLockWait`.

A non-root caller can manage keyslots on a block device when the lock
directory admits its group, for example with a `tmpfiles.d` entry
`d /run/cryptsetup 0770 root disk -`. Both tools then work unprivileged.

## Error semantics

The errors this matrix exercises are each feature's own
(`ErrMetadataLockUnavailable`, `ErrLockContended`:
[volumes/engineering.md](../volumes/engineering.md#error-semantics);
`ErrKeyslotNotFound`:
[keyslots/architecture.md](../keyslots/architecture.md#untrusted-keyslots);
`ErrUnsupportedRequirement`, `ErrNotLUKS2`, `ErrUnsupported`:
[header/architecture.md](../header/architecture.md)).
This folder does not define new error types; it is where their
cryptsetup-interop behavior is measured and asserted.

## Test strategy

**Unit** (`make test-unit`): the detached-header keyslot test (needs the
cryptsetup binary), `TestFromSegmentRefusals` and the `pkg/luks2` tests under
[Not opened here](#not-opened-here). **Integration**
(`make integration-test`, build tag `integration`, run in the devcontainer's
integration image as a compose service with `test/tools/docker-run`'s
privilege set): the rest of the matrix above, plus
the metadata-lock state table, run against cryptsetup 2.7.5 and the host
kernel in the integration container. The interop run fails when
`cryptsetup --version` is not `CryptsetupVersion`
(`test/internal/harness/cryptsetupversion.go`), and a unit test holds this
page and [architecture.md](architecture.md) to the same version. The container's capability set
(`SYS_ADMIN`, `MKNOD`, `SETUID`/`SETGID`, the keyring/mount seccomp allowances,
the dm/loop device-cgroup rules) is documented and pinned flag by flag in
`test/tools/docker-run`'s `privileges` function; this folder does
not duplicate that inventory, since it is test infrastructure rather than
compatibility policy; it is in
[volumes/engineering.md](../volumes/engineering.md#the-integration-container).

`compatmatrix`, `fipsimport`, `headercopies`, `keyslotparams`, `luks114`,
`reencrypt`, `reencrypt_finish`, `sha1af` and `zeropassfailure` live in
`test/integration/interop/`; `zeropassfailure` drives no cryptsetup. `lockcompat` and `lockwait` stay in `pkg/luks2`
as `lockcompat_integration_test.go`/`lockwait_integration_test.go`, under
`//go:build integration`, because each overrides a `volumeSys` seam
(`calibratedCountFloor`, `lockHeld`) the public API must not expose; see
[architecture.md](architecture.md#component-boundaries) for the rule and the
other two files it applies to.

## Observability

No logging. The matrix above is this library's compatibility surface, not an
emitted signal.
