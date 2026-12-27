# FIPS 140-3 — user guide

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

Prerequisites: a build running under `GODEBUG=fips140=on` or
`fips140=only`. There is no separate installation step; FIPS mode is a Go
runtime setting.

## Create a volume that uses only FIPS-approved algorithms

```bash
sudo env GODEBUG=fips140=only luks2 create /dev/sdb1
```

No options are needed: the default KDF in FIPS mode is already
PBKDF2-SHA512. Requesting Argon2 explicitly is refused before any prompt.
`sudo` drops most of the caller's environment, so set `GODEBUG` through
`env` after `sudo`, as above.

## Migrate an existing volume to FIPS-approved algorithms

The FIPS import has no CLI verb: a program built on the library runs it, on
a volume it has opened read-write, with the volume's passphrase
([api.md](api.md#import-a-volume) shows the call). The import adds an
approved keyslot for that passphrase, rewrites the non-approved digests, and
then removes the keyslots FIPS mode cannot run.

Run it in a process that is **not** in FIPS mode — the migration itself
needs to read the non-approved keyslots it is replacing. Keep the
passphrase you migrated with: the import removes every other passphrase whose
keyslot is not approved, unless `KeepNonApproved` is set. Passphrases of
keyslots that are already approved keep working.

## Recognize when a migration is needed

Opening a volume in a FIPS process that only has Argon2 or SHA-1 keyslots
fails with a message asking for a one-time import from a process that is not
in FIPS mode, and listing the affected
keyslots/digests ([volumes/cli.md](../volumes/cli.md#failures)). That is the
signal to run the migration above, not a sign of a damaged volume.

## Troubleshooting

| Symptom | Likely cause | Next step |
|---|---|---|
| `create --pbkdf argon2id` is refused in FIPS mode | Argon2 is never approved, by design | Omit `--pbkdf` to get the FIPS default, or run outside FIPS mode |
| `open` fails asking for a FIPS import | The volume only has non-approved keyslots | Run the import from a non-FIPS process, once |
| The import fails partway through | Interrupted by a crash or a cancelled call | Every intermediate state still opens with the original passphrase. Re-run it; if it reports an unreadable primary header, first rebuild that with `(*Volume).RestorePrimaryHeader` or cryptsetup |
| A SHA-1 keyslot (from an old `cryptsetup convert`) cannot be read | SHA-1 is refused in FIPS mode before any hashing | Migrate it, or open with a non-FIPS process |
