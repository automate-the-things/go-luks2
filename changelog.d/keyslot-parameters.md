### Added

- **keyslot-parameters**: `KeyslotCipher` and `KeyslotKeySize` in `FormatParams` and `KeyslotParams` choose a new keyslot's area cipher and key size (`ChangeKeyslot` ignores them), and such volumes open both ways with cryptsetup; the zero values keep `aes-xts-plain64`. An unknown spec is refused with `ErrUnsupported`, and FIPS mode takes only AES-XTS at 256 or 512 bits. ([#606](../../issues/606))
- **keyslot-parameters**: `luks2 create` and `luks2 addkey` take `--keyslot-cipher` and `--keyslot-key-size`. An unsupported cipher, or a key size that is not a positive multiple of 8, is refused before the passphrase prompt; a size the cipher or FIPS mode does not take is refused after it, before the volume is written. ([#606](../../issues/606))

### Fixed

- **keyslot-parameters**: The refusal of an unknown KDF type names it as a KDF type, quotes the value and lists the supported types. The refusals of an unknown keyslot cipher, an Argon2 cost and an unsupported integrity segment no longer say the same thing twice. ([#652](../../issues/652))
- **keyslot-parameters**: An error text names its kind once: a wrapper no longer repeats the kind that its cause prints, and the FIPS mode refusals of a keyslot cipher or key size and the refusals of an unsupported reencryption no longer repeat it in words. `errors.Is` and `errors.As` match as before. ([#652](../../issues/652))
