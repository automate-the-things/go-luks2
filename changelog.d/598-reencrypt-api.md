### Added

- **`Volume.Reencrypt` rotates a volume key in place and `Volume.ResumeReencrypt` continues a run this library or cryptsetup started (#598).**
  Every keyslot of the old key must be named with its credential and is
  rebound to the new key with its KDF and priority kept; tokens follow their
  keyslots. The cipher may change among those `Format` writes (FIPS mode
  accepts `aes-xts-plain64` only). Checksum, journal and none resilience are
  supported, forward only; `ResumeReencrypt` opens both keys with one
  passphrase, like `cryptsetup reencrypt --resume-only`. An open volume is
  refused with `ErrDeviceInUse`; datashift, backward, encrypt, decrypt and
  integrity changes are refused with `ErrUnsupported`.
