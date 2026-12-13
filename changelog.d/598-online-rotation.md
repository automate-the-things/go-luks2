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
- The default resilience is journal: a logical sector size does not establish
  that a block is written untorn across a power loss, and journal recovery does
  not depend on it. A fresh checksum run is refused with `ErrUnsupported`, since
  no write path this library uses guarantees an untorn block; a checksum run
  another tool started is still resumed, and its data must be a whole number of
  checksum blocks. Checksum recovery tries the wholly rewritten block first.
  Before a resumed checksum run writes its next zone, it moves to journal
  resilience under a new verification digest,
  as cryptsetup's resilience change on resume does, unless the device writes an
  encryption sector atomically.
- A resumed checksum run, including one cryptsetup started with 4096-byte
  checksum blocks over 512-byte sectors, recovers its hot zone block by block:
  a block is accepted only as its checksum confirms it, as old ciphertext, as
  new ciphertext, or as a mix of the two torn at encryption-sector boundaries.
  A block nothing confirms is refused before any write. Checksum blocks smaller
  than an encryption sector are resolved a whole sector at a time, since a
  sector is decrypted as one unit.
- Online rotation refuses: a live table whose cipher, IV offset, sector size or
  options a reload would not reproduce (such as `allow_discards` it would drop);
  a short read of a live zone, which is never checkpointed; a header that
  declares any unimplemented requirement besides the reencryption itself,
  in repair as in every write, including an unknown reencryption version;
  resuming, after a failed check, a mapping an interrupted run left suspended;
  a mapping with a table pending in its inactive slot, which a resume would
  activate; and, on a fresh start, a mapping an administrator suspended.
- The rotation preflight writes nothing until the mapping, the key, the cipher
  and the credentials pass: a stale header copy is repaired only after.
- In FIPS mode, `ResumeReencrypt` refuses a recorded destination cipher a fresh
  rotation refuses, such as `aes-cbc-essiv:sha256`.
- A resume validates the recorded progress before any reload (an out-of-range
  or misaligned boundary is `ErrInvalidHeader`, as is a completed fixed-length
  segment shorter than the data), discards only a pending table the rotation
  itself loaded (on a mapping the run left suspended, under the run's keyring
  keys, split at the boundary the header records), and refuses with `ErrBusy`
  a mapping another holder suspends during the run, leaving it suspended.
- Each reload checks, right before its resume, that the pending table is still
  the one it loaded; a table another manager loaded in between, or the mapping
  renamed, is refused and the mapping stays suspended with nothing resumed.
- Reencryption start and resume refuse, before any header write or suspension,
  a run whose largest checkpoint would not fit the header's JSON area.
- A header copy left stale during reencryption is repaired only by the
  rotation, after its verification digest confirms the reencryption state and
  its recorded progress passes validation; a refused resume leaves the stale
  copy as it was.
- Live-table reads ask the kernel to wipe its ioctl buffer (`DM_SECURE_DATA_FLAG`).
- An interruption during online initialization no longer leaves orphan
  keyslots: the new-key keyslots are written by the reencryption's own init
  header write.
