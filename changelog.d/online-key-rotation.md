### Added

- **online-key-rotation**: `Volume.Reencrypt` replaces the volume key in place, and `Volume.ResumeReencrypt` continues a run that this library or cryptsetup started. Without `ReencryptParams.Mapping` the volume must be inactive; an open one is refused with `ErrDeviceInUse`. ([#598](../../issues/598))
- **online-key-rotation**: `ReencryptParams.Mapping` names the volume's active dm-crypt mapping and rotates it while it stays mounted; link `pkg/dmcrypt` in and use `journal` resilience. The mapping must be the volume's, writable, not suspended and the device's only holder. ([#598](../../issues/598))
- **online-key-rotation**: An online run that fails after a zone's data write leaves the mapping suspended, so no I/O reaches a half-written zone. Call `ResumeReencrypt` with the same `Mapping` to recover it. A new table that does not load before any data is written leaves the mapping running on the table it had. ([#598](../../issues/598))
- **online-key-rotation**: Every keyslot of the old key is named with its credential and rebound to the new key with its KDF and priority kept, and tokens follow their keyslots. The cipher may change among those `Format` writes; FIPS mode accepts `aes-xts-plain64` only, for a resumed run too. ([#598](../../issues/598))
- **online-key-rotation**: The default resilience is `journal`, which recovers a run interrupted by a crash. With `none`, the data of the interrupted zone is lost. ([#598](../../issues/598))
- **online-key-rotation**: A fresh `checksum` run is refused with `ErrUnsupported`, because no write path guarantees an untorn encryption sector. A `checksum` run another tool started moves to `journal` on resume, and is refused with the volume unchanged if it stopped inside a hot zone that must be written again. ([#598](../../issues/598))
- **online-key-rotation**: Datashift, backward, encrypt and decrypt modes, integrity-protected volumes and a change of integrity are refused with `ErrUnsupported`. ([#598](../../issues/598))
- **online-key-rotation**: A header whose reencryption state cryptsetup would refuse, or whose backup segments are ambiguous, is refused on read. Every other write refuses a volume in reencryption. ([#598](../../issues/598))

### Fixed

- **online-key-rotation**: A reencryption header that breaks a structural rule is refused before anything is written, so the device is untouched. ([#652](../../issues/652))
