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
