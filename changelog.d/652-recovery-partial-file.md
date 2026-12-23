### Fixed

- **A failed `--output` save no longer leaves a partial recovery key file (#652).**
  When writing, syncing or closing the file failed after `recovery generate` or
  `recovery add` had created it, the partial file stayed behind and the next
  try was refused because the path existed. The file is now removed; a file
  that was already there is still refused and never touched.
