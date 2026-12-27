# Wipe — user guide

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

Prerequisites: the volume must be closed first
([volumes/cli.md](../volumes/cli.md#close)). Both wipe modes need root on a
block device.

## Make a volume permanently unopenable, quickly

```bash
sudo luks2 wipe /dev/sdXN
```

This destroys the header copies and keyslots only; it is fast because it does
not touch the (still-encrypted) data segment. A header backup taken before
it (`cryptsetup luksHeaderBackup`) still holds the keyslots, so restoring it
opens the data again: if such a backup exists and is not destroyed too, use
the full wipe below. Use this when the goal is "nobody can open this again,"
not "nobody can recover any bytes from this medium."

## Destroy the data itself before disposing of a device

```bash
sudo luks2 wipe --full --verify /dev/sdXN
```

This is slow: it overwrites the whole device and reads it back to confirm.
For a device you are about to discard entirely, add `--trim`.

## Troubleshooting

| Symptom | Likely cause | Next step |
|---|---|---|
| `wipe` refuses with a device-in-use error | The volume is still open or mounted | `luks2 unmount` then `luks2 close` first |
| A header-only `wipe` of a volume whose header was already damaged reports success | No header copy had a valid checksum, so only the first 32 KiB and every recognizable copy were zeroed; keyslot material further out may remain | Use `--full`; a header-only wipe cannot target an area it cannot find |
| `wipe --full --verify` fails verification | A byte did not match the final pass (the error gives its offset), possibly a flaky device | Re-run; if it fails consistently, suspect the medium itself |
| `wipe --full --verify` says the device sits on a loop device that reads its backing file through the page cache | The overwrite finished, but it cannot be confirmed on the medium | Run `losetup --direct-io=on` on that loop device, then wipe again |
| `usage: wipe: --<option> only applies with --full` | `--passes`, `--random`, `--standard`, `--verify`, `--no-verify` or `--trim` without `--full` | Add `--full`, or drop the option for a header-only wipe |
| `Wipe canceled: ...` | The answer to the prompt was not exactly `YES`, or standard input was empty | Type `YES`, or pass `--batch-mode` in a script |
