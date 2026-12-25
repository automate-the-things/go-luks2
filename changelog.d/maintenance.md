### Security

- **maintenance**: Building go-luks2 needs Go 1.27.5, which fixes standard-library vulnerabilities in Go 1.27.4. go-enclave moves from v0.12.0-alpha to v0.13.22-alpha (a nil sealing context no longer panics and an empty source is refused; go-enclave is now under Apache-2.0 instead of MIT), `golang.org/x/crypto` from v0.58.0 to v0.62.0, `golang.org/x/sys` from v0.50.0 to v0.51.0 and `golang.org/x/term` from v0.48.0 to v0.49.0, with no API change for callers. ([#564](../../issues/564), [#624](../../issues/624), [#707](../../issues/707))
