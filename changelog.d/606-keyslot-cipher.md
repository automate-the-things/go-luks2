### Added

- **`FormatParams` and `KeyslotParams` take a keyslot-area cipher and key size
  (#606).** `KeyslotCipher` and `KeyslotKeySize` choose the keyslot area's
  `area.encryption` and `area.key_size`, as cryptsetup's `--keyslot-cipher`
  and `--keyslot-key-size`; the zero values keep `aes-xts-plain64`. An unknown
  spec, or an AES-CBC spec in FIPS mode, is refused with `ErrUnsupported`.
  Volumes with a non-default keyslot cipher interoperate with cryptsetup both
  ways, and `MigrateParams.KDF.Hash` sets the hash `MigrateToFIPS` rewrites
  digests at.
