### Added

- **The header package builds the headers cryptsetup writes when it starts and checkpoints an online reencryption (#598).**
  `ReencryptInit` adds the reencrypt keyslot, the backup segments, the new and
  verification digests and the requirement flag. `ReencryptCheckpoint`
  rewrites the segment table and the digest assignment for a checkpoint. Both
  are pure functions: `Volume.Reencrypt` writes these headers, and every other
  write refuses a container in reencryption.
