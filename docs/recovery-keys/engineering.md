# Recovery keys — engineering

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

## Exported surface

### `pkg/luks2` (`recovery.go`, `provider.go`)

```go
type RecoveryKeyFormat uint8
const (RecoveryDashed RecoveryKeyFormat = iota; RecoveryHex; RecoveryBase64)
func (f RecoveryKeyFormat) String() string
func ParseRecoveryKeyFormat(name string) (RecoveryKeyFormat, error)
const DefaultRecoveryKeyLength = 32
type RecoveryKey struct{ /* unexported */ }
type RecoveryKeyOption func(*recoveryOptions)
func WithRecoveryFormat(f RecoveryKeyFormat) RecoveryKeyOption
func WithRecoveryLength(n int) RecoveryKeyOption
func NewRecoveryKey(opts ...RecoveryKeyOption) (*RecoveryKey, error)
func (r *RecoveryKey) Format() RecoveryKeyFormat
func (r *RecoveryKey) Hash() string                       // SHA-256 of the text, hex
func (r *RecoveryKey) WriteTo(w io.Writer) (int64, error)  // the text; never a Go string
func (r *RecoveryKey) Destroy()
func ParseRecoveryKey(text enclave.ByteAccess) (enclave.ByteAccess, error)
func (v *Volume) AddRecoveryKey(ctx context.Context, key *Key, rk *RecoveryKey, p KeyslotParams) (Enrollment, error)
type Enrollment struct { Keyslot KeyslotInfo; Token int }
```

`WriteTo(io.Writer)` is the only way to get the text out: a credential never
becomes a Go string in this API (it cannot be wiped). `internal/cli`
(`recoveryfile.go`) does its own file reads/writes against `WriteTo`/
`ParseRecoveryKey`; the library itself has no file I/O in this path. A
failure of the writer is `ErrIO` wrapping the writer's error; only a failure to
reach the protected memory holding the credential is `ErrProtectedMemory`.

No free function saves, loads or verifies a recovery key. `make
api-diff` holds this surface to its disposition baseline
(`test/tools/apidump/baseline/disposition-luks2.tsv`): `GenerateRecoveryKey`
is renamed to `NewRecoveryKey`, and `SaveRecoveryKey`, `LoadRecoveryKey`,
`LoadRecoveryCredential`, `RecoveryCredential` and `VerifyRecoveryKey` are
deleted.

## Invariants

- The printed/written text, not the decoded bytes, is what the keyslot
  holds, so the same recovery key opens the volume through stock cryptsetup.
  `ParseRecoveryKey` only trims surrounding whitespace and refuses anything
  that is not one line (`ErrInvalidCredential`); it does not decode, so a key
  whose keyslot holds the decoded bytes has no exported path.
- Two-phase enrollment: `AddRecoveryKey` reports no display failure, so a
  library caller should show or persist the key first. The CLI adds first,
  then prints. If the CLI's `recovery add` cannot print the
  key (the write to standard output fails), the keyslot and token are removed
  again and the command fails; `--output` is written only after a successful
  print, so an unprinted key was never saved. If a removal fails, the message
  names the command that finishes it (`killslot` or `token remove`) (CLI
  behavior, [cli.md](cli.md)).
- A credential presented to `(*Volume).Unlock` is subject
  to the same untrusted-keyslot bounds as any other credential
  ([keyslots/architecture.md](../keyslots/architecture.md#untrusted-keyslots)).

## Generated credentials

Recovery keys are random bytes drawn by the library, so there is no offline
search for an iteration count to slow down. For keyslots written by
`AddRecoveryKey` the floor is 1000 (`kdf.MinPBKDF2Iterations`,
`internal/kdf/cost.go`), which is what systemd writes (`pbkdf2`, `sha512`,
1000). `WithRecoveryLength` is bounded below by 32 bytes (`ErrInvalidArgument`
otherwise). `Enroll` ([tokens/engineering.md](../tokens/engineering.md)) keeps
the full passphrase floor. The exemption is an unexported policy type; no
exported option selects it.

`--length` is the number of random bytes, default 32; zero means 32. It must
be at least 32 (256 bits), and the rendered key at most 512 characters. Keep
the default.

| `--format` | Example | Characters for 32 bytes |
|---|---|---|
| `dashed` (default) | `56D3DF-C65CED-…` (uppercase hex, groups of 6) | 74 |
| `hex` | `6920392130c6…` (lowercase) | 64 |
| `base64` | `nzosS4HeB8Wm…=` | 44 |

Any other format value, an empty one included, is a usage error (exit 1)
raised before the passphrase is read.

## Error semantics

| Error | Meaning |
|---|---|
| `ErrInvalidArgument` | Format name is not `dashed`/`hex`/`base64`, a length below 32 bytes or a rendering over 512 characters (`MaxPassphraseLength`), a nil `key` or `rk`, a `Slot` already in use, an invalid `Priority`, or a KDF cost out of range (`*KDFCostError`), such as a forced PBKDF2 count below 1000 or above `header.MaxKDFIterations` |
| `ErrKeyslotNotFound` | `KeyslotParams.Slot` is outside 0–31 |
| `ErrWrongKey` | `key` matches no digest in the volume's header |
| `ErrFIPSNotApproved` | A KDF, hash or keyslot cipher that FIPS 140-3 mode refuses |
| `ErrUnsupported` | `AddRecoveryKey` was given a KDF, hash or keyslot cipher this package does not implement |
| `ErrInvalidCredential` | `ParseRecoveryKey` got empty input or more than one line |
| `ErrReadOnly` | `AddRecoveryKey` on a volume opened `WithReadOnly()`; nothing is written |
| `ErrClosed` | `AddRecoveryKey` on a closed volume |
| `ErrNoSpace` | No free token slot, no free keyslot or no room in the keyslots area; checked before the keyslot is written |
| `ErrIO` | `WriteTo`'s writer failed (wrapped); also the default kind of a failed token write whose keyslot was removed again |
| `ErrProtectedMemory` | `WriteTo` could not reach the locked memory holding the credential, or `AddRecoveryKey`'s `key` was destroyed |
| `*OrphanedKeyslotError` (`ErrOrphanedKeyslot`) | The keyslot was added, but the token write failed or the keyslot did not open when it was read back, and it could not be removed again; `Keyslot` is the slot to kill by hand. `OrphanedKeyslotError.Unwrap` reports `ErrOrphanedKeyslot`, `ErrKeyProvider` and the original failure |

Fail closed: a failed token write, or a new keyslot that does not open when it
is read back, removes the keyslot before the error returns, under a context
that ignores cancellation, so no keyslot is left that no token describes unless
the removal itself fails (`*OrphanedKeyslotError`).

A keyslot or token written as JSON `null` (from any source, not specific to
recovery keys) is dropped on read; see
[header/engineering.md](../header/engineering.md).

## Persistence

The recovery keyslot is an ordinary LUKS2 keyslot (schema:
[header/engineering.md](../header/engineering.md)); what is specific to a
recovery key is the `systemd-recovery` token naming its slot
([tokens/engineering.md](../tokens/engineering.md#token-types)) and the lower KDF
floor above. `--output` writes a file with mode 0400: comment lines with the
volume UUID, keyslot, token and checksum, then the key.

## Test strategy

Covered by `pkg/luks2`'s unit suite (generation, rendering, parsing, the
lower floor, the two-phase rollback on a token-write failure) and the
cryptsetup compatibility matrix's `recovery key*` rows and
`TestCLI_FIPSModeCreateAndRecoveryAddOpenWithCryptsetup`
([cryptsetup-interop/engineering.md](../cryptsetup-interop/engineering.md)).

## Observability

No logging. Neither the CLI nor the library reports a problem releasing a
recovery credential's enclave; the release outcome is dropped
([volumes/engineering.md](../volumes/engineering.md#key-custody-detail)).
