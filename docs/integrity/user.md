# Integrity — user guide

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

An authenticated volume turns silent corruption or tampering into a read
error: a sector changed on the medium fails to read with `EIO` instead of
returning altered data. It does not detect a sector or device restored to an
older copy of itself. Flags are in [cli.md](cli.md).

## Tasks

### Format an authenticated volume

```bash
sudo luks2 create --integrity hmac-sha256 /dev/sdb1
```

The whole device is written once, so this takes as long as a full wipe.
Use `hmac-sha512` for longer tags (64 bytes per sector instead of 32). The
tags take space: the mapped device is smaller than the partition.

For a disk image, attach it to a loop device first; `--integrity` refuses a
file path.

### Open and close it

```bash
sudo luks2 open /dev/sdb1 data
sudo mkfs.ext4 /dev/mapper/data   # first time only: create makes no filesystem here
sudo luks2 mount data /mnt/data
sudo luks2 unmount /mnt/data
sudo luks2 close data
```

`open` creates `/dev/mapper/data_dif` (dm-integrity) and
`/dev/mapper/data` (dm-crypt). Use `/dev/mapper/data`. `close` removes both.

### Use a volume cryptsetup made, or open ours with cryptsetup

A volume made with `cryptsetup luksFormat --integrity hmac-sha256` or
`hmac-sha512` opens with `luks2 open`. A volume `luks2 create --integrity`
made opens with `cryptsetup open`.

### From Go

Set `luks2.FormatParams.Integrity` and link `pkg/dmcrypt`; see
[api.md](api.md).

## Troubleshooting

| Symptom | Cause | What to do |
|---|---|---|
| `--integrity needs a block device`, or `file already exists` | The path is a file, or a file to be created | Attach the image to a loop device and pass the loop device |
| `create` is slow | Every sector is written to give it a valid tag | Expected; it is a full-device write |
| `open` refuses the volume as unsupported | A cryptsetup volume with another integrity type (e.g. `crc32c`), a dm-integrity journal, or an AES-GCM volume in FIPS mode | Only `hmac(sha256)` and `hmac(sha512)` over `aes-xts-plain64`, and `aead` over `aes-gcm-random` outside FIPS mode, are supported |
| `open` exits 4 naming the dm-integrity superblock | The superblock is damaged or does not match the header | The data area was not formatted, or was overwritten; if `create` was interrupted, run it again with `--force`, which overwrites the header it left |
| Reads fail with `EIO` | The sector's data or tag changed on the medium | The sector is lost; restore it from a backup |
| `close` reports `data_dif` could not be removed | Something still holds the dm-integrity device | Release it, then run the `dmsetup remove` command the message names |
| A name is refused at `open` | `<name>_dif` must also fit the 127-byte limit | Use a shorter name |
| Reencryption refuses the volume | Reencryption of authenticated segments is not supported | Copy the data to a new volume |
