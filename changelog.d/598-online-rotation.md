### Added

- **Key rotation of an open volume through its live dm-crypt mapping (#598).**
  `ReencryptParams.Mapping` names the volume's active mapping: `Reencrypt` and
  `ResumeReencrypt` suspend it around each hot zone and reload it with the zone
  under the new key, so the volume stays mounted. Before the header changes,
  the mapping must carry the volume's UUID, map only its device over the whole
  data segment, and be the device's only holder; pkg/dmcrypt must be linked in.
  A failure after a zone's data write leaves the mapping suspended until
  `ResumeReencrypt` with the same mapping recovers it.
- The run holds the mapping's device node open from start to end and suspends,
  loads and resumes it by device number, so a rename or a new mapping under the
  same name cannot receive the rotation's tables or resumes.
- Checksum resilience is used only where an encryption sector cannot tear;
  otherwise the default falls back to journal resilience, so a power loss
  inside a sector is recovered without data loss.
- Online rotation refuses: a live table whose cipher, IV offset, sector size or
  options a reload would not reproduce (such as `allow_discards` it would drop);
  a short read of a live zone, which is never checkpointed; a header that
  declares any unimplemented requirement besides the reencryption itself,
  in repair as in every write; and resuming, after a failed check, a mapping
  an interrupted run left suspended.
- An interruption during online initialization no longer leaves orphan
  keyslots: the new-key keyslots are written by the reencryption's own init
  header write.
