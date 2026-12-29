# Keyslot parameters — architecture

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

Two LUKS2 header values that a caller can choose, as cryptsetup lets them:

- the keyslot-area cipher and key size, a keyslot's `area.encryption` and
  `area.key_size` (cryptsetup's `--keyslot-cipher` and `--keyslot-key-size`);
- the hash of the PBKDF2 digest that `Volume.MigrateToFIPS` writes.

Defaults: `aes-xts-plain64` with a 512-bit key at the default volume key, and
PBKDF2-SHA-256 for a migrated digest.

| Page | Covers |
| --- | --- |
| [api.md](api.md) | The fields, their zero values, and the calls that read them |
| [cli.md](cli.md) | `--keyslot-cipher` and `--keyslot-key-size` |
| [engineering.md](engineering.md) | Refusals, FIPS rules and the tests |
| [user.md](user.md) | Choosing a keyslot cipher, moving a keyslot to another one |

## Where the code is

| Part | File |
| --- | --- |
| Accepted area ciphers and key sizes | `internal/areacipher/areacipher.go` (`Parse`, `Specs`, `WriteSpec`, `Transform.ValidateKeySize`) |
| Resolving a spec and size to an area, FIPS checks | `pkg/luks2/keyslotparams.go` (`resolveKeyslotArea`) |
| Format: keyslot 0's area | `pkg/luks2/format.go` (`FormatParams`, `areaKeyBytes`) |
| New keyslots: `AddKeyslot`, `AddRecoveryKey`, `Enroll` | `pkg/luks2/keyslot.go` (`KeyslotParams`), `pkg/luks2/keyslotwrite.go`, `pkg/luks2/recovery.go`, `pkg/luks2/provider.go` |
| Rewritten keyslots: `ChangeKeyslot` | `pkg/luks2/keyslotwrite.go`, `pkg/luks2/keyslot.go` |
| Migration digest | `pkg/luks2/fips.go` (`MigrateParams`), `pkg/luks2/fipsmigrate.go` |
| CLI flags | `internal/cli/keyslotcipherflags.go` |
| Interop tests | `test/integration/interop/keyslotparams_test.go` |

## Interoperability

Both directions are tested against cryptsetup:

- a volume cryptsetup formats with
  `--keyslot-cipher aes-cbc-essiv:sha256 --keyslot-key-size 256` opens in
  go-luks2;
- a volume go-luks2 formats with a non-default keyslot cipher opens in
  cryptsetup, and `luksDump` shows that cipher;
- after `MigrateToFIPS` rewrites a digest at SHA-512, cryptsetup still opens
  the volume.

The tests are listed in [engineering.md](engineering.md#tests). The interop
suite as a whole is described in
[cryptsetup-interop](../cryptsetup-interop/architecture.md).
