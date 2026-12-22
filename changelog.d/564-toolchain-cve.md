### Security

- **Toolchain image: fixed HIGH findings in gosec and trivy (#642).** The image
  scan refused the toolchain image: gosec was built against golang.org/x/net
  v0.62.0 (CVE-2026-97044), and the trivy v0.77.0 release binary, the newest
  upstream release, carries the same x/net and the go1.27.4 standard library.
  gosec's x/net pin moves to v0.64.0. The image now builds trivy v0.77.0 from
  its go.sum-verified module source with the image's Go 1.27.5 and x/net
  v0.64.0, as it builds gosec, and checks both at build time.
  `make trivy-install` still installs the checksum-pinned release archive.
