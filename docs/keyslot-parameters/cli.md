# Keyslot parameters — CLI

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

`create` and `addkey` take the keyslot-area cipher and key size, named as
cryptsetup names them. The flags are declared in
`internal/cli/keyslotcipherflags.go`. No other command takes them, and there
is no flag for the migration digest hash.

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--keyslot-cipher <spec>` | string | `aes-xts-plain64` | Cipher of the new keyslot's area: `aes-xts-plain64`, `aes-xts-plain`, `aes-cbc-essiv:sha256`, `aes-cbc-plain64` or `aes-cbc-plain` |
| `--keyslot-key-size <bits>` | integer, bits | XTS: the volume key's size (512 at the default), and 512 with `create --integrity`; CBC: 256 | Key size of that area |

```bash
sudo luks2 create --keyslot-cipher aes-cbc-essiv:sha256 --keyslot-key-size 256 /dev/sdb1
sudo luks2 addkey --keyslot-cipher aes-xts-plain64 --keyslot-key-size 256 /dev/sdb1
```

A spec outside the five, or a key size that is not a positive multiple of 8,
is a usage error: it is refused before any passphrase is asked for and exits
1. A size the cipher cannot use, and the FIPS-mode refusals in
[api.md](api.md#keyslot-area-cipher), come from the library and also exit 1.
The exit codes are in [volumes/cli.md](../volumes/cli.md#exit-status).

The commands' other flags are in [volumes/cli.md](../volumes/cli.md#create)
and [keyslots/cli.md](../keyslots/cli.md#addkey).
