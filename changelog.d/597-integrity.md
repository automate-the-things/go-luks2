### Added

- **A typed model of the LUKS2 segment `integrity` object and the supported
  authenticated-encryption combinations (#597).** `aes-xts-plain64` with
  `hmac(sha256)` (the default) or `hmac(sha512)` is FIPS-approved;
  `aes-gcm-random` with `aead` is refused in FIPS mode. A header cryptsetup
  wrote still re-encodes byte for byte.
- **Unlock and activation of authenticated segments over dm-integrity
  (#597).** A volume cryptsetup formatted with `--integrity hmac-sha256` now
  unlocks and opens: `<name>_dif` (dm-integrity) is created first and
  `<name>` maps dm-crypt over it, matching cryptsetup's own tables; a failure
  at either layer removes both, and closing removes the crypt mapping, then
  `<name>_dif`. `luks2.Target` gains an `Integrity` field. Combinations
  outside the supported set, and `aead` in FIPS mode, are still refused at
  unlock.
- **Formatting authenticated volumes that cryptsetup opens (#597).**
  `luks2.FormatParams` gains an `Integrity` field and `luks2 create` an
  `--integrity <type>` flag (`hmac-sha256`, `hmac-sha512`; block devices
  only). The volume key is the cipher key followed by the integrity key; the
  segment carries the `integrity` member as cryptsetup 2.7 writes it. After
  the header, the kernel writes the dm-integrity superblock and zeros are
  written through the stacked mapping so every sector carries a valid tag.
  Unknown combinations are refused with `ErrUnsupported`, and non-approved
  ones in FIPS mode with `ErrFIPSNotApproved`, before the device is opened.
- **What an authenticated segment detects, per mode (#597).** In every
  supported integrity mode a modified sector fails to read with `EIO`; a
  sector or device written back to an older authentic copy of itself is not
  detected and the older data reads back. Authenticated volumes protect
  against modification, not rollback. The table is in the dm-crypt
  activation architecture document and linked from `luks2 create`.
