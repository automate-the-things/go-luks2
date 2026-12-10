# keyslot-parameters

> **Status: NORMATIVE** · Scope: go-luks2 · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Keyslot cipher and digest as LUKS2 format parameters.

## Acceptance

The keyslot-area cipher and key size and the FIPS-migration digest are format parameters (defaults `aes-xts-plain64`/512 and PBKDF2-SHA-256), written to and read from the LUKS2 header as cryptsetup does. Acceptance: a volume formatted with `--keyslot-cipher aes-cbc-essiv:sha256` by cryptsetup opens, and one formatted by go-luks2 with a non-default keyslot cipher opens with cryptsetup.
