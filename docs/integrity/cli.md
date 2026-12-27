# Integrity — CLI

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

One flag on `luks2 create`. `open` and `close` need no flag: they read the
segment and build or remove both layers. Exit statuses are the one table in
[volumes/cli.md](../volumes/cli.md#exit-status).

## `create --integrity`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--integrity <type>` | string | empty: a plain segment | `hmac-sha256` or `hmac-sha512` (cryptsetup's spelling), or the header spelling `hmac(sha256)`, `hmac(sha512)` |

- The cipher is `aes-xts-plain64` with a 512-bit cipher key; `create` has no
  cipher or key-size flag. The volume key is 96 bytes for `hmac-sha256` and
  128 bytes for `hmac-sha512`.
- Block devices only. A path that does not exist yet is refused with exit 1
  before the file is made.
- The data area is written with zeros once, through the stacked mapping:
  `create` takes as long as writing the whole device.
- Any other value exits 1 (`ErrUnsupported`). `aead` is unreachable from the
  CLI: it needs `aes-gcm-random`, which only `luks2.FormatParams` can select.
- The other `create` flags (`--key-file`, KDF and keyslot cipher options,
  `--batch-mode`, `--force`) work as in
  [volumes/cli.md](../volumes/cli.md#create).

```bash
sudo luks2 create --integrity hmac-sha256 /dev/sdb1
sudo luks2 create --integrity hmac-sha512 --batch-mode /dev/sdb1
```

## `open` and `close` on an authenticated volume

```bash
sudo luks2 open /dev/sdb1 data     # creates data_dif, then data
sudo luks2 close data              # removes data, then data_dif
```

`open` also maps a volume cryptsetup formatted with `--integrity
hmac-sha256` or `hmac-sha512`, or, outside FIPS mode, with `--cipher
aes-gcm-random --integrity aead`. A combination outside those, a dm-integrity
journal, or `aead` in FIPS mode is refused before any key is derived
(exit 1). A dm-integrity superblock that is damaged, or whose tag or block
size does not match the header, exits 4 (`ErrInvalidHeader`).
