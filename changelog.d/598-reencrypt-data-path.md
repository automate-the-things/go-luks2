### Added

- **The library rewrites a volume from its old key to a new one in place, resumably, on file images (#598).**
  It writes the
  reencryption init header, rewrites the data hot zone by hot zone with
  checksum resilience and a checkpoint header after each zone, recovers a
  zone interrupted by a crash from its stored checksums, and writes the final
  header.
