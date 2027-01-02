### Added

- **online-key-rotation**: `Volume.Reencrypt` replaces the volume key in place, and `Volume.ResumeReencrypt` continues a run that this library or cryptsetup started. Without `ReencryptParams.Mapping` the volume must be inactive; an open one is refused with `ErrDeviceInUse`. ([#598](../../issues/598))
- **online-key-rotation**: `ReencryptParams.Mapping` names the volume's active mapping and rotates the key while the volume stays open and mounted, for `Reencrypt` and `ResumeReencrypt`. The program must import `pkg/dmcrypt`; without it the run is refused with `ErrUnsupported`. ([#598](../../issues/598))
- **online-key-rotation**: Every keyslot of the old key is named with its credential and rebound to the new key with its KDF and priority kept; a PBKDF2 iteration count is measured again. Tokens follow their keyslots. ([#598](../../issues/598))
- **online-key-rotation**: The cipher may change among those `Format` writes; FIPS mode accepts `aes-xts-plain64` only, for a resumed run too, and refuses `aes-cbc-essiv:sha256` with an error that matches both `ErrFIPSNotApproved` and `ErrUnsupported`. ([#598](../../issues/598))
- **online-key-rotation**: The default resilience is `journal`, which recovers a run interrupted by a crash. With `none`, the data of the interrupted zone is lost. ([#598](../../issues/598))
- **online-key-rotation**: A fresh `checksum` run is refused with `ErrUnsupported`, because no write path guarantees an untorn encryption sector. A `checksum` run another tool started moves to `journal` on resume, and is refused with the volume unchanged if it stopped inside a hot zone that was written in part. ([#598](../../issues/598))
- **online-key-rotation**: Datashift, backward, encrypt and decrypt modes, integrity-protected volumes and a change of integrity are refused with `ErrUnsupported`. ([#598](../../issues/598))
- **online-key-rotation**: A header whose reencryption state cryptsetup would refuse, or whose backup segments are ambiguous, is refused on read. ([#598](../../issues/598))
- **online-key-rotation**: A volume in reencryption refuses to unlock, and refuses every change except `ResumeReencrypt`, `Format` and `Erase`; `Unlock` returns `ErrUnsupportedRequirement`. Finish the run with `ResumeReencrypt` or `cryptsetup reencrypt --resume-only`, after `cryptsetup repair <device>` when the run stopped inside its hot zone. ([#598](../../issues/598))

### Fixed

- **online-key-rotation**: A reencryption header that breaks a structural rule is refused before anything is written, so the device is untouched. ([#652](../../issues/652))
- **online-key-rotation**: A key rotation whose final header cannot be encoded, or whose write is refused before it starts, no longer advances the in-memory header's sequence id. ([#598](../../issues/598))
