### Added

- **Key rotation of an open volume through its live dm-crypt mapping (#598).**
  `ReencryptParams.Mapping` names the volume's active mapping: `Reencrypt` and
  `ResumeReencrypt` suspend it around each hot zone and reload it with the zone
  under the new key, so the volume stays mounted. Before the header changes,
  the mapping must carry the volume's UUID, map only its device over the whole
  data segment, and be the device's only holder; pkg/dmcrypt must be linked in.
  A failure after a zone's data write leaves the mapping suspended until
  `ResumeReencrypt` with the same mapping recovers it.
