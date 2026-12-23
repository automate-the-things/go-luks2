### Added

- **The library rewrites a volume from its old key to a new one in place, resumably (#598).**
  It writes the reencryption init header, rewrites the data hot zone by hot
  zone with a checkpoint header after each zone, and writes the final header.
  A zone interrupted by a crash is recovered from what checksum resilience
  (the default) or journal resilience stored; with resilience `none` nothing is
  stored and that zone's data is lost.
