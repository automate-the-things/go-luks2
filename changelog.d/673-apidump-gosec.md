### Fixed

- **The API dump converts a constant integer to a string as Go does (#673).**
  `string(x)` of an integer constant outside the valid code points now gives
  U+FFFD; before, a value above 32 bits was cut down and could read as a
  different character in the dumped surface. The tool also reads `go.mod`
  through an `os.Root` on each directory it searches, and the security scan
  passes again.
