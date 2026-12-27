### Added

- **online-key-rotation**: `Volume.Reencrypt` replaces the volume key of an inactive volume in place, and `Volume.ResumeReencrypt` continues a run that this library or cryptsetup started. An open volume is refused with `ErrDeviceInUse`. ([#598](../../issues/598))
- **online-key-rotation**: Every keyslot of the old key is named with its credential and rebound to the new key with its KDF and priority kept, and tokens follow their keyslots. The cipher may change among those `Format` writes; FIPS mode accepts `aes-xts-plain64` only and refuses `aes-cbc-essiv:sha256` with an error that matches both `ErrFIPSNotApproved` and `ErrUnsupported`. ([#598](../../issues/598))
- **online-key-rotation**: A run interrupted by a crash is recovered with `checksum` resilience (the default) or `journal`. With `none`, the data of the interrupted zone is lost. ([#598](../../issues/598))
- **online-key-rotation**: Datashift, backward, encrypt and decrypt modes and a change of integrity are refused with `ErrUnsupported`. ([#598](../../issues/598))
- **online-key-rotation**: A header whose reencryption state cryptsetup would refuse, or whose backup segments are ambiguous, is refused on read. Every other write refuses a volume in reencryption. ([#598](../../issues/598))

### Fixed

- **online-key-rotation**: A reencryption header that breaks a structural rule is refused before anything is written, so the device is untouched. ([#652](../../issues/652))
