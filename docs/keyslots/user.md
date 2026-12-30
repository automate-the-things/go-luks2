# Keyslots — user guide

> **Status: NORMATIVE** · Last verified: 2026-12-27 against da60691e
> Conflicts with this document are defects. Fix them here first.

Prerequisites: an existing LUKS2 volume ([volumes/user.md](../volumes/user.md)).
Managing keyslots on a file you own needs no root.

## Add a second passphrase

```bash
sudo luks2 addkey --key-file current.key --new-key-file next.key /dev/sdb1
sudo luks2 keyslots /dev/sdb1   # confirm the new slot
```

Leave out `--key-file` or `--new-key-file` to type that passphrase at a prompt.

## Revoke a lost or compromised passphrase

Use `killslot` with a different, still-valid passphrase — you do not need the
compromised one to remove it:

```bash
sudo luks2 killslot --key-file current.key /dev/sdb1 3
```

Close the volume first: a block device that is mounted or mapped is refused.
If you cannot name a slot number, list them first with `luks2 keyslots`.

## Rotate a passphrase without changing its slot

```bash
sudo luks2 changekey --key-file old.key --new-key-file new.key /dev/sdb1 0
```

## Check a passphrase still works, before relying on it

```bash
sudo luks2 testkey --key-file /etc/luks/backup.key /dev/sdb1
```

This changes nothing on disk; use it to verify a key file was written
correctly before trusting it for unattended unlock.

## Troubleshooting

The error texts below are printed after the prefix
`luks2: <operation> <device>: `, for example
`luks2: Volume.Unlock /dev/sdb1: master key verification failed`.

| Symptom | Likely cause | Next step |
|---|---|---|
| `addkey`, `changekey`, `removekey` or `killslot` fails with `master key verification failed` (exit 2) | The existing passphrase is wrong; for `changekey` and `removekey` it must be the one in the named slot | Check it with `testkey`; use `killslot` to remove a slot with another slot's passphrase |
| `removekey`/`killslot` fails with `removal would leave no keyslot that can open the volume` | It is the last keyslot that can open the volume | Add another keyslot or recovery key first |
| `changekey`, `removekey` or `killslot` fails with `keyslot area overlaps a keyslot that can still open the volume` | The slot's area overlaps another keyslot that still holds a key, or a data segment, or lies outside the keyslots area | Leave the slot; inspect the header with `luks2 header show` |
| `removekey` or `killslot` fails with `the device is in use` (exit 5) | The volume is mounted, mapped or held open exclusively | Unmount and close it, then run the command again |
| `addkey` or `changekey` fails with `no space` | All 32 keyslots are used, or the keyslots area has no room for another keyslot or for the copy `changekey` writes | Remove an unused keyslot, then run the command again: a new keyslot takes the first free gap that holds it. If the freed space is too small, remove another |
| `addkey --keyslot-cipher` is refused in FIPS 140-3 mode | FIPS mode takes only AES-XTS keyslot areas at 256 or 512 bits | Use `aes-xts-plain64` with `--keyslot-key-size 256` or `512` |
| A credential from `cryptsetup luksAddKey --unbound` cannot authorize anything | Unbound keyslots are never tried by unlock and do not count toward the last-keyslot guard | Use a bound keyslot's credential instead |
