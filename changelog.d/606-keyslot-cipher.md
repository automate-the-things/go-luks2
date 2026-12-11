### Added

- **`FormatParams` and `KeyslotParams` take a keyslot-area cipher and key size
  (#606).** `KeyslotCipher` and `KeyslotKeySize` choose the keyslot area's
  `area.encryption` and `area.key_size`, as cryptsetup's `--keyslot-cipher`
  and `--keyslot-key-size`; the zero values keep `aes-xts-plain64`. An unknown
  spec is refused with `ErrUnsupported`; FIPS mode takes only AES-XTS at 256
  or 512 bits, so an AES-CBC spec or a 384-bit XTS key is refused there too.
  Volumes with a non-default keyslot cipher interoperate with cryptsetup both
  ways.
