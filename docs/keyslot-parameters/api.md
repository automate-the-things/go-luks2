# Keyslot parameters: API

The keyslot-area cipher and key size are options on the calls that write a
keyslot, as cryptsetup's `--keyslot-cipher` and `--keyslot-key-size`.

| Field | On | Zero value |
| --- | --- | --- |
| `KeyslotCipher string` | `FormatParams`, `KeyslotParams` | `aes-xts-plain64` |
| `KeyslotKeySize int` (bits) | `FormatParams`, `KeyslotParams` | XTS: the volume key's length when it keys AES-XTS, else 512 (512 at the default volume key); AES-CBC: 256 |

- The accepted specs are those `areacipher.Parse` reads: `aes-xts-plain64`,
  `aes-xts-plain`, `aes-cbc-essiv:sha256`, `aes-cbc-plain64`, `aes-cbc-plain`.
- A spec outside that list is refused with `ErrUnsupported`. FIPS mode takes
  only AES-XTS at 256 or 512 bits (XTS-AES-128 and XTS-AES-256, SP 800-38E):
  an AES-CBC spec, or an XTS key size of 384 bits, is refused with
  `ErrUnsupported` that also matches `ErrFIPSNotApproved`. A zero key size
  that would follow a 384-bit volume key is 512 bits in FIPS mode.
- A key size the cipher cannot use (XTS: 256, 384, 512 bits; CBC: 128, 192,
  256 bits) is refused with `ErrInvalidArgument`.
- `Volume.Format` writes keyslot 0's `area.encryption` and `area.key_size`
  from them. `AddKeyslot`, `AddRecoveryKey` and `Enroll` take them per call,
  as `cryptsetup luksAddKey --keyslot-cipher` does: a new keyslot defaults to
  `aes-xts-plain64` whatever the volume's other keyslots use.
- `ChangeKeyslot` ignores both: the rewritten keyslot keeps its own area
  cipher (a CBC area is rewritten as `aes-xts-plain64`, as before).
- Refusals happen before the device is written.
- The CLI takes them as `--keyslot-cipher` and `--keyslot-key-size` on
  `create` and `addkey` ([volumes/cli.md](../volumes/cli.md#keyslot-cipher-options)).

## Migration digest

This section documents existing behaviour: `MigrateToFIPS` already took the
digest hash from `MigrateParams.KDF`; this row adds tests of it, not code.

| Field | On | Zero value |
| --- | --- | --- |
| `KDF.Hash crypto.Hash` | `MigrateParams` | SHA-256 |

`Volume.MigrateToFIPS` rewrites every digest whose KDF is not approved (an
Argon2 or PBKDF2-SHA1 digest) as PBKDF2 at `MigrateParams.KDF`'s hash, and
gives the new PBKDF2 keyslot the same hash. A digest already on an approved
PBKDF2 hash is left as it is.

## Interoperability

The interop suite (`test/integration/interop/keyslotparams_test.go`) checks
both directions against cryptsetup:

- `TestCryptsetupKeyslotCipherOpensInGoLUKS2`: a volume cryptsetup formats
  with `--keyslot-cipher aes-cbc-essiv:sha256 --keyslot-key-size 256` opens in
  go-luks2, which reads that cipher back from the keyslot's `area`.
- `TestGoLUKS2KeyslotCipherOpensInCryptsetup`: a volume go-luks2 formats with
  `KeyslotCipher` `aes-cbc-essiv:sha256` or `aes-xts-plain64` (256 bits)
  passes `cryptsetup open --test-passphrase`, and `luksDump` shows the cipher.
- `TestMigrationDigestParameter`: `MigrateToFIPS` with `KDF.Hash` SHA-512
  rewrites a PBKDF2-SHA1 volume's digest as `pbkdf2`/`sha512`, and cryptsetup
  still opens the volume. The fixture is a cryptsetup volume at its defaults
  whose digest 0 the test rewrites as PBKDF2-SHA1, so it needs no SHA-1
  support from the host's cryptsetup. The unit test
  `TestMigrateToFIPSRewritesTheDigestAtTheRequestedHash` asserts the same
  without a device.
