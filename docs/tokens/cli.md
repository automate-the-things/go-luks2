# Tokens — CLI

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

```
luks2 token list   <device>
luks2 token show   <device> <id>
luks2 token export [--file <path>] <device> <id>
luks2 token import --file <path> <device> <id>
luks2 token remove <device> <id>
luks2 token free   <device>
luks2 token exists <device> <id>
luks2 token count  <device>
```

Tokens are header metadata saying what opens a keyslot. The tokens luks2 writes
itself hold no key material; `import` stores a token as given. `<id>` is a whole number 0–31; anything else is a usage error
before the device is opened. Format and types:
[engineering.md](engineering.md#token-types). The verbs are in
`internal/cli/token.go`.

| Flag | Verbs | Type | Default |
|---|---|---|---|
| `--file <path>` | `export` | path, or `-` for standard output | standard output |
| `--file <path>` | `import` | path, or `-` for standard input | none: required |

Only `export` and `import` take a flag. The other verbs take positional
arguments only and do no option parsing; for `list`, `free` and `count`, an
option given in place of `<device>` is a usage error (exit 1).

`list`, `show`, `export`, `free`, `exists` and `count` open the volume
read-only. `import` and `remove` write the header.

```
$ luks2 token list /srv/data.luks
Slot  Type                 Keyslots
0     systemd-recovery     [1]
1     systemd-tpm2         [2]
```

- `list` prints tokens by ascending id. A volume with none prints
  `<device> has no tokens.`
- `show` and `export` print the token as indented JSON, including members this
  tool does not model. `export --file <path>` writes it to a file (created or
  truncated) and prints `Token <id> written to <path>`. An absent id fails
  with `token <id> not found` (`ErrTokenNotFound`).
- `import` reads at most 64 KiB; larger input is refused. Input that is not a
  token JSON object is a usage error. A token with no `type` is refused
  (`ErrInvalidArgument`), and so is one naming a keyslot the header does not
  have (`ErrInvalidHeader`). The token replaces any token with that id, and the
  command prints `Token <id> stored on <device>`.
- `remove` deletes the token only. **The keyslot still opens the volume**; to
  revoke the credential use [`killslot`](../keyslots/cli.md#removekey-and-killslot).
  On success it prints `Token <id> removed from <device>` and says that the
  keyslot is unchanged. An absent id fails with `ErrTokenNotFound`.
- `free` prints the lowest free id, and fails with `ErrNoSpace` when all 32
  are used. `count` prints how many tokens there are. Both print a bare number.
- `exists` prints `Token <id> is present on <device>` or `... is not present
  ...`, and answers in its exit status: 0 present, 1 absent. Other failures
  keep their own [exit status](../volumes/cli.md#exit-status), which is also 1
  for a usage error and for any error with no status of its own; only an absent
  token prints the `is not present` line.

```bash
sudo luks2 token export --file token0.json /dev/sdb1 0
sudo luks2 token export /dev/sdb1 0 | sudo luks2 token import --file - /dev/sdb1 1
if sudo luks2 token exists /dev/sdb1 0 >/dev/null; then echo present; fi
```
