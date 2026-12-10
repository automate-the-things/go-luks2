# Keyslot parameters: API

The keyslot-area cipher and key size are options on the calls that write a
keyslot, as cryptsetup's `--keyslot-cipher` and `--keyslot-key-size`.

| Field | On | Zero value |
| --- | --- | --- |
| `KeyslotCipher string` | `FormatParams`, `KeyslotParams` | `aes-xts-plain64` |
| `KeyslotKeySize int` (bits) | `FormatParams`, `KeyslotParams` | XTS: the volume key's length when it keys AES-XTS, else 512 (512 at the default volume key); AES-CBC: 256 |

- The accepted specs are those `areacipher.Parse` reads: `aes-xts-plain64`,
  `aes-xts-plain`, `aes-cbc-essiv:sha256`, `aes-cbc-plain64`, `aes-cbc-plain`.
- A spec outside that list is refused with `ErrUnsupported`. In FIPS mode an
  AES-CBC spec is refused with `ErrUnsupported` that also matches
  `ErrFIPSNotApproved`: only AES-XTS wraps keyslots there.
- A key size the cipher cannot use (XTS: 256, 384, 512 bits; CBC: 128, 192,
  256 bits) is refused with `ErrInvalidArgument`.
- `Volume.Format` writes keyslot 0's `area.encryption` and `area.key_size`
  from them. `AddKeyslot`, `AddRecoveryKey` and `Enroll` take them per call,
  as `cryptsetup luksAddKey --keyslot-cipher` does: a new keyslot defaults to
  `aes-xts-plain64` whatever the volume's other keyslots use.
- `ChangeKeyslot` ignores both: the rewritten keyslot keeps its own area
  cipher (a CBC area is rewritten as `aes-xts-plain64`, as before).
- Refusals happen before the device is written.
