### Added

- **The library rewrites a volume from its old key to a new one in place, resumably, on file images (#598).**
  The data path is unexported until the API lands: it writes the
  reencryption init header, rewrites the data hot zone by hot zone with
  checksum resilience and a checkpoint header after each zone, recovers a
  zone interrupted by a crash from its stored checksums, and writes the final
  header. Only key rotation with `aes-xts-plain64` data, forward, with
  checksum resilience is supported; anything else is refused before a write.
