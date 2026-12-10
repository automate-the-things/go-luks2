### Added

- **A typed model of the LUKS2 segment `integrity` object and the supported
  authenticated-encryption combinations (#597).** `aes-xts-plain64` with
  `hmac(sha256)` (the default) or `hmac(sha512)` is FIPS-approved;
  `aes-gcm-random` with `aead` is refused in FIPS mode. A header cryptsetup
  wrote still re-encodes byte for byte, and unlocking an integrity segment is
  still refused until activation lands.
