# Keyslot parameters — API

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

## Keyslot-area cipher

The keyslot-area cipher and key size are fields of the parameters of every
call that writes a new keyslot, as cryptsetup's `--keyslot-cipher` and
`--keyslot-key-size`.

| Field | On | Zero value |
| --- | --- | --- |
| `KeyslotCipher string` | `FormatParams`, `KeyslotParams` | `aes-xts-plain64` |
| `KeyslotKeySize int` (bits) | `FormatParams`, `KeyslotParams` | XTS: the volume key's length when it is an AES-XTS key size (256, 384 or 512 bits), else 512; AES-CBC: 256 |

- `Volume.Format` writes keyslot 0's `area.encryption` and `area.key_size`
  from `FormatParams`. On an authenticated volume (`FormatParams.Integrity`
  set) the zero XTS key size is 512, as cryptsetup writes.
- `Volume.AddKeyslot`, `Volume.AddRecoveryKey` and `Volume.Enroll` take them
  from their `KeyslotParams`, per call. A new keyslot defaults to
  `aes-xts-plain64` whatever the volume's other keyslots use, as
  `cryptsetup luksAddKey` does.
- `Volume.ChangeKeyslot` ignores both. The rewritten keyslot keeps its area
  cipher and key size; an AES-CBC area is rewritten as `aes-xts-plain64`.
- The accepted specs are the five `areacipher.Parse` reads:
  `aes-xts-plain64`, `aes-xts-plain`, `aes-cbc-essiv:sha256`,
  `aes-cbc-plain64`, `aes-cbc-plain`.
- `FormatParams.Validate` applies the same checks, with `Integrity` set or
  not; on an authenticated volume it judges the zero XTS key size as 512, as
  `Format` does. Every refusal happens before the device is written.

| Refusal | Error |
| --- | --- |
| A spec outside the five | `ErrUnsupported` |
| A key size that is negative or not a whole number of bytes | `ErrInvalidArgument` |
| A key size the cipher cannot use (XTS: 256, 384, 512 bits; CBC: 128, 192, 256 bits) | `ErrInvalidArgument` |
| In FIPS mode, an AES-CBC spec | `ErrUnsupported`, also matching `ErrFIPSNotApproved` |
| In FIPS mode, an XTS key size of 384 bits | `ErrUnsupported`, also matching `ErrFIPSNotApproved` |

FIPS mode takes only AES-XTS at 256 or 512 bits (XTS-AES-128 and
XTS-AES-256, SP 800-38E). In FIPS mode a zero key size that would follow a
384-bit volume key is 512 bits.

```go
err := v.Format(ctx, pass, luks2.FormatParams{
	KeyslotCipher:  "aes-cbc-essiv:sha256",
	KeyslotKeySize: 256,
})
```

The CLI flags are in [cli.md](cli.md).

## Migration digest

| Field | On | Zero value |
| --- | --- | --- |
| `KDF.Hash crypto.Hash` | `MigrateParams` | SHA-256 |

`Volume.MigrateToFIPS` rewrites every digest that is not approved (an Argon2
digest, a PBKDF2-SHA-1 digest, or a salt under 128 bits) as PBKDF2
at `MigrateParams.KDF`'s hash, and gives the new PBKDF2 keyslot the same
hash. An approved digest is left as it is. A digest that is not approved and
does not match the volume key stops the migration with `ErrFIPSMigration`
before anything is written. So does a digest this package cannot read, such
as PBKDF2 at SHA-224 or SHA3-256; that error also matches `ErrInvalidHeader`.
`Migration.MigratedDigests` lists the digests it rewrote. A
`MigrateParams.KDF` that names Argon2 is refused with `ErrFIPSNotApproved`
before anything is written.

```go
m, err := v.MigrateToFIPS(ctx, pass, luks2.MigrateParams{
	KDF: luks2.KDFParams{Type: luks2.KDFPBKDF2, Hash: crypto.SHA512},
})
```
