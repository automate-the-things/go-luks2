### Added

- **keyslot-parameters**: `KeyslotCipher` and `KeyslotKeySize` in `FormatParams` and `KeyslotParams` choose a keyslot's area cipher and key size, and such volumes open both ways with cryptsetup; the zero values keep `aes-xts-plain64`. An unknown spec is refused with `ErrUnsupported`, and FIPS mode takes only AES-XTS at 256 or 512 bits. ([#606](../../issues/606))
- **keyslot-parameters**: `luks2 create` and `luks2 addkey` take `--keyslot-cipher` and `--keyslot-key-size`. A bad value is refused before the passphrase prompt. ([#606](../../issues/606))
