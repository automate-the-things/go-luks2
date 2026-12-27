# Recovery keys — user guide

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

Prerequisites: an existing LUKS2 volume and a passphrase that already opens
it ([volumes/user.md](../volumes/user.md)).

## Create a recovery key and keep it somewhere safe

```bash
sudo luks2 recovery add --key-file current.key --output /root/recovery.txt /dev/sdb1
```

Leave out `--key-file` to type the current passphrase at a prompt.

The key is printed once and, with `--output`, also saved to a file (mode
0400). Copy it somewhere away from the machine: a password manager, a printed
backup, a safe. There is no way to retrieve it again later — if it is lost,
generate and add a new one while the old passphrase still works.

## Check a saved recovery key still works

```bash
sudo luks2 recovery verify --recovery-file /root/recovery.txt /dev/sdb1
```

This is read-only and safe to run periodically to confirm a backup is still
good. It exits 0 and prints `The recovery key opens <device>` when the key
works.

## Use a recovery key to open a volume

Type it exactly as printed, dashes and case included:

```bash
sudo luks2 open /dev/sdb1 backup
# at the passphrase prompt, paste the recovery key text
```

It also works with stock cryptsetup (`cryptsetup open /dev/sdb1 backup`),
because the keyslot holds the printed text itself.

## Troubleshooting

| Symptom | Likely cause | Next step |
|---|---|---|
| `recovery verify` prints `That recovery key does NOT open <device>` and exits 2 | The key was mistyped (dashes and case count), or the keyslot holds decoded bytes, not the text | Re-type it exactly as printed; if it still fails, re-enroll as below |
| `recovery verify` rejects a key that looks right | The keyslot holds decoded bytes, not the text | Re-enroll a fresh key with `recovery add` while a passphrase still opens the volume; no exported function decodes the old form |
| `recovery add` printed the key but then failed | Writing to `--output` failed after the key was already added (an existing file is refused, never overwritten) | The key is already live in the keyslot; copy it from the terminal output before it scrolls away |
| `recovery add` failed and the keyslot is gone | The key could not be printed (output write failed), so the keyslot and token were rolled back; `--output` is written only after the key is printed | Make sure standard output is not redirected somewhere that fails, then re-run |
| `recovery add` failed and stderr says `Remove it with: luks2 killslot …` or `luks2 token remove …` | The key could not be printed and removing its keyslot or token failed too | Run the command stderr names |
| `recovery add` or `generate` exits 1 with `unknown recovery key format` | `--format` is not `dashed`, `hex` or `base64` | Drop `--format` or pick one of the three |
