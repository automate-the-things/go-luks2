### Added

- **The header package reports how far an online reencryption has run, and linear segments round-trip byte for byte (#598).**
  `ReencryptState.Progress` reads the done part, the remaining part and the hot
  zone from the segment table, and `ReencryptSegmentsAt` gives the table
  cryptsetup commits at a checkpoint, refusing one it would never write. A
  linear segment is now rewritten with exactly the members it was read with.
  Performing a reencryption is not implemented yet.
