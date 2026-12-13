### Added

- **`luks2 create` and `luks2 addkey` take `--keyslot-cipher` and
  `--keyslot-key-size` (#606).** They choose the new keyslot's area cipher and
  key size, as cryptsetup's options of the same names; with neither given the
  keyslot stays `aes-xts-plain64`. An unknown spec or a key size that is not a
  whole number of bytes is refused before the passphrase prompt.
