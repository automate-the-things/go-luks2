# cryptsetup interop — user guide

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3 and cryptsetup 2.7.5
> Conflicts with this document are defects. Fix them here first.

## Move a volume between go-luks2 and cryptsetup

Nothing special is required: a volume formatted with `luks2 create` opens
with `cryptsetup open`, and vice versa. The two tools write and read the same
on-disk format, measured by the matrix in
[engineering.md](engineering.md#the-interop-matrix). This includes
authenticated (`--integrity`) volumes of the integrity types
`hmac(sha256)` and `hmac(sha512)` (with `aes-xts-plain64`), and `aead` with
`aes-gcm-random`, which go-luks2 accepts outside FIPS 140-3 mode. A segment of any other integrity type, `crc32c` or `hmac(sha1)` for
instance, is refused.

```bash
sudo luks2 create /dev/sdb1
sudo cryptsetup open /dev/sdb1 backup   # opens the same volume
```

```bash
sudo cryptsetup luksFormat /dev/sdc1
sudo luks2 open /dev/sdc1 data           # opens the same volume
```

## Know what go-luks2 refuses that cryptsetup allows

Before relying on a volume or header shape that cryptsetup accepts, check
[architecture.md](architecture.md#stricter-than-cryptsetup). Every row there
is a deliberate refusal (a short passphrase, a detached-header activation) or
omission (persistent `allow-discards`), not a bug to work around. The
containers go-luks2 does not open (an interrupted reencryption, LUKS1, a
non-AES keyslot cipher, an integrity type other than the three above) are listed in
[engineering.md](engineering.md#not-opened-here).

## Troubleshooting

| Symptom | Likely cause | Next step |
|---|---|---|
| A volume `cryptsetup` opens refuses with `luks2 open` | It is one of the shapes go-luks2 does not open (a reencryption not yet finished, LUKS1, a non-AES keyslot cipher, an integrity type other than `hmac(sha256)`, `hmac(sha512)` or `aead`, an integrity segment whose `integrity.key_size` disagrees with its type, the `inline-hw-tags` requirement) | The "Not opened here" table in [engineering.md](engineering.md#not-opened-here) names the exact error. Finish a reencryption with `cryptsetup reencrypt --resume-only <device>` (if cryptsetup asks for a repair first, run `cryptsetup repair <device>`, then the resume again) or the library's `(*Volume).ResumeReencrypt`; convert LUKS1 with `cryptsetup convert --type luks2` |
| A write (`addkey`, `token import`, ...) fails with a lock error while cryptsetup seems to be waiting forever on the same device | go-luks2's lock wait times out at 30 s where cryptsetup waits indefinitely | Retry once the other process releases the lock, or find what is holding it |
| `luks2` and `cryptsetup` disagree about a header's validity | Confirm both are reading the same copy (primary or secondary); see [header/cli.md](../header/cli.md#show-and-secondary) | If they still disagree on the same copy, this is a defect: file it |
