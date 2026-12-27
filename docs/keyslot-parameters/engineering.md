# Keyslot parameters — engineering

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

## Invariants

- The accepted area ciphers are a closed list, `areacipher.Parse` in
  `internal/areacipher/areacipher.go`. A spec not on it is refused, never
  replaced by the default.
- Every call that takes a keyslot cipher resolves the area through one function,
  `resolveKeyslotArea` in `pkg/luks2/keyslotparams.go`: `Volume.Format`,
  `FormatParams.Validate`, `Volume.AddKeyslot`, `Volume.AddRecoveryKey` and
  `Volume.Enroll`.
- The area is read back as the header declares it: a keyslot whose
  `area.encryption` is `aes-cbc-essiv:sha256` is decrypted as CBC, so a
  wrong declaration fails its digest here as it does in cryptsetup.
- A new keyslot's area never follows another keyslot's area: with no
  `KeyslotCipher` it is `aes-xts-plain64`.
- `Volume.ChangeKeyslot` keeps the slot's XTS area and rewrites an AES-CBC
  area as `aes-xts-plain64`.

## Errors and fail-closed paths

All refusals happen before the device is written.

| Path | Refused with |
| --- | --- |
| Spec outside the list | `ErrUnsupported` |
| Key size negative, not a whole number of bytes, or one the cipher cannot use | `ErrInvalidArgument` |
| FIPS mode: AES-CBC spec, or an XTS key size other than 256 or 512 bits | `ErrUnsupported` wrapping `ErrFIPSNotApproved` |
| CLI: spec outside the list, or size not a positive multiple of 8 | usage error, exit 1, before any prompt |
| `MigrateToFIPS` with a `MigrateParams.KDF` naming Argon2 | `ErrFIPSNotApproved` |

In FIPS mode the default is never a non-approved size: a zero key size that
would follow a 384-bit volume key resolves to 512 bits.

## Tests

| Test | File | Checks |
| --- | --- | --- |
| `TestFormatWritesTheChosenKeyslotArea` | `pkg/luks2/keyslotparams_test.go` | Format writes the chosen area |
| `TestAddKeyslotWritesTheChosenKeyslotArea` | same | AddKeyslot writes the chosen area |
| `TestEveryKeyslotWriterTakesTheKeyslotCipher` | same | AddRecoveryKey and Enroll take it too |
| `TestAddKeyslotRefusesANonApprovedKeyslotAreaInFIPSMode` | same | FIPS refusals |
| `TestResolveKeyslotAreaKeySizeInFIPSMode`, `TestResolveKeyslotAreaDefaults` | same | Zero-value sizes |
| `TestFormatRefusesABadKeyslotArea` | same | Refusals before a write |
| `TestMigrateToFIPSRewritesTheDigestAtTheRequestedHash` | same | Migrated digest at SHA-512, no device |
| `TestUnsupportedKeyslotCipherErrorMatchesBothSentinels` | `pkg/luks2/keyslotareacipher_test.go` | The refusal of a keyslot on disk with an unsupported area cipher matches both `ErrUnsupported` and `ErrKeyslotNotFound` |
| `TestKeyslotCipherFlagsResolve` | `internal/cli/keyslotcipherflags_test.go` | CLI flag parsing |
| `TestCryptsetupKeyslotCipherOpensInGoLUKS2` | `test/integration/interop/keyslotparams_test.go` | A cryptsetup `aes-cbc-essiv:sha256`/256 volume opens in go-luks2, which reads that area back |
| `TestGoLUKS2KeyslotCipherOpensInCryptsetup` | same | go-luks2 volumes with `aes-cbc-essiv:sha256`/256 and `aes-xts-plain64`/256 pass `cryptsetup open --test-passphrase`; `luksDump` shows the cipher |
| `TestMigrationDigestParameter` | same | `MigrateToFIPS` at SHA-512 rewrites a PBKDF2-SHA1 digest as `pbkdf2`/`sha512`; cryptsetup still opens the volume |

The migration fixture is a cryptsetup volume at its defaults whose digest 0
the test rewrites as PBKDF2-SHA1, so the host's cryptsetup needs no SHA-1
support. The interop tests need root and device-mapper and run with
`make integration-test`.
