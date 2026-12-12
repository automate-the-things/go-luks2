### Added

- **Volumes formatted by `cryptsetup luksFormat --integrity` now unlock and
  activate (#597).** An authenticated segment (aes-xts-plain64 with
  hmac(sha256) or hmac(sha512), no journal encryption or journal integrity)
  maps as cryptsetup maps it: dm-crypt's AEAD cipher over a dm-integrity
  device `<name>_dif`, which `Deactivate` removes along with the mapping.
  `luks2.Target` gains an `Integrity` field that describes the dm-integrity
  layer. In FIPS mode only AES-128-XTS and AES-256-XTS keys are admitted. A
  tag catches a modified sector, but not an older authentic sector replayed
  at the same position.
- **`FormatParams.Integrity` formats an authenticated segment (#597).** The
  header records the integrity type as cryptsetup does, the volume key is
  the cipher key followed by the integrity key, and the dm-integrity
  superblock is zeroed. `dmcrypt.FormatIntegrity` then has the kernel format
  the dm-integrity layer and, with `wipe`, writes zeros through the mapping
  so every sector carries a valid tag; until then `Activate` refuses the
  volume and `IntegrityTarget.Unformatted` reports the state.
