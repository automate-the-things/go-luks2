### Fixed

- **Reencryption headers are checked before they are written (#652).** The
  init and checkpoint headers of `Volume.Reencrypt` and
  `Volume.ResumeReencrypt` now pass the header-wide structural rules before
  the first byte reaches the device; only the reencryption requirement is let
  through, as before. A header that breaks such a rule is refused with the
  device untouched.
- **`FormatParams.Validate` checks the keyslot cipher of an authenticated
  volume (#652).** With `Integrity` set it now refuses the `KeyslotCipher` and
  `KeyslotKeySize` that `Format` refuses, instead of leaving them to `Format`.
- **Corrected documentation (#652).** The locked-memory budget is about 1 MiB
  per concurrent operation whatever tool wrote the header, not 8 MiB; the
  activation page quotes `select the segment to activate`, the text the code
  prints; the wipe `Progress` fields and the recovery-key PBKDF2 floor (1,000
  iterations) are stated as the code reports them.
