# Keyslot parameters — user guide

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

A keyslot stores an encrypted copy of the volume key. This guide shows how to
choose the cipher and key size that encrypt that copy. Most volumes need
neither option: the default, `aes-xts-plain64`, is the one to keep unless a
policy or another tool asks for something else.

These options do not change how the volume's data is encrypted.

Prerequisites: a block device to format, or an existing LUKS2 volume with a
passphrase that opens it.

## Choose the cipher for a new volume

Treat everything on the device as lost after `create`. Without `--integrity` it
does not wipe the old data blocks. It refuses a device that already holds a
filesystem or LUKS signature unless `--force` is given. The options apply to
the volume's first keyslot:

```bash
sudo luks2 create --keyslot-cipher aes-xts-plain64 --keyslot-key-size 256 /dev/sdb1
```

The size is in bits. AES-XTS takes 256, 384 or 512; AES-CBC takes 128, 192 or
256. The accepted cipher names and defaults are in [cli.md](cli.md).

## Add a keyslot with a different cipher

```bash
sudo luks2 addkey --keyslot-cipher aes-xts-plain64 --keyslot-key-size 256 /dev/sdb1
```

`addkey` asks for a passphrase that already opens the volume, then for the new
one. A new keyslot does not copy the other keyslots' cipher: without the
options it uses the default.

## Move an existing keyslot to another cipher

`changekey` does not take these options. Add a second keyslot, prove that it
opens the volume, then remove the first. The example replaces the keyslot in
slot 0, which `old.key` opens, with one in slot 5, which `new.key` opens. Slot
5 must be free:

```bash
sudo luks2 addkey --slot 5 --key-file old.key --new-key-file new.key \
    --keyslot-cipher aes-xts-plain64 --keyslot-key-size 512 /dev/sdb1
sudo luks2 keyslots /dev/sdb1                     # slot 5 shows the new cipher
sudo luks2 testkey --key-file new.key /dev/sdb1   # the new passphrase opens the volume
sudo luks2 removekey --key-file old.key /dev/sdb1 0
```

Use a new passphrase that no other keyslot on the volume has, so that
`testkey` proves the new keyslot.

`changekey` keeps an AES-XTS keyslot's cipher, and rewrites an AES-CBC keyslot
as `aes-xts-plain64`.

## See which cipher a keyslot uses

```bash
sudo luks2 keyslots /dev/sdb1
```

The `Encryption` column is the keyslot's cipher. The `Key size` column is the
size of the volume key in bytes, not the size set with `--keyslot-key-size`.
For that size, use `sudo cryptsetup luksDump /dev/sdb1` and read the keyslot's
`Cipher key` line.

## Use the volume with cryptsetup

cryptsetup has options of the same names. Each tool opens the keyslots the
other writes with the ciphers in [cli.md](cli.md); go-luks2 does not open a
keyslot that cryptsetup wrote with any other cipher. See
[cryptsetup-interop](../cryptsetup-interop/user.md).

## Troubleshooting

| Symptom | Likely cause | Next step |
|---|---|---|
| `--keyslot-cipher "…" is not supported` | The name is not one of the five accepted ciphers | Pick one from the list the message prints |
| `--keyslot-key-size requires a number of bits above zero and a multiple of 8` | The size is not a number, is zero or negative, or is not a multiple of 8 | Give the size in bits, for example `256` |
| `keyslot key size of N bits cannot key …` | The cipher does not take that size, or the size was given in bytes | Give the size in bits. AES-XTS: 256, 384 or 512; AES-CBC: 128, 192 or 256 |
| `keyslot cipher "…"; use an aes-xts keyslot cipher` or `keyslot key size of N bits for …; use 256 or 512 bits`, then `algorithm not approved in FIPS 140-3 mode` | In FIPS mode these options take only AES-XTS at 256 or 512 bits | Use `aes-xts-plain64` with `--keyslot-key-size 256` or `512` |

Each of these is refused before the device is written.
