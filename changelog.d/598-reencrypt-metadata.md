### Added

- **The header package reads and validates the online-reencryption state cryptsetup leaves in a header (#598).**
  A `reencrypt` keyslot that cryptsetup would refuse is now refused as an
  invalid keyslot, and a header whose backup segments are named ambiguously by
  its digests is refused on read. Every other write refuses a container in
  reencryption; only `Reencrypt` and `ResumeReencrypt` write one.
