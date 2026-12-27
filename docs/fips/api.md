# FIPS 140-3 — API

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

The Go API, embedded transport only. go-luks2 is an embedded Go
library; it has no REST, gRPC, QUIC, MCP or Unix-socket transport.

| Capability | Embedded (Go call) |
|---|---|
| Get the default KDF for the current mode | `DefaultKDFType() KDFType` (`KDFPBKDF2` in FIPS mode, `KDFArgon2id` otherwise) |
| Check, before any device is touched, whether a KDF may be used in this process | `(KDFParams).Validate() error` (in FIPS mode refuses an Argon2 KDF, named or implied by an Argon2 cost field, and a PBKDF2 `Hash` of SHA-1, with `ErrFIPSNotApproved`) |
| Recognize a volume FIPS mode cannot open until it is imported | `(*Volume).Unlock` in a FIPS process fails with a `*FIPSImportRequiredError` naming the non-approved keyslots and digests; `errors.Is(err, ErrFIPSImportRequired)` |
| Migrate a volume to only the algorithms FIPS mode approves | `(*Volume).MigrateToFIPS(ctx context.Context, pass enclave.ByteAccess, p MigrateParams) (*Migration, error)` |

`MigrateParams.KeepNonApproved` keeps the original keyslots (a
half-migration: `Migration.Complete` is then false and
`Migration.RetainedNonApproved` lists them); `MigrateParams.KDF` sets the new
PBKDF2 keyslot's cost and hash, and the hash of every rewritten digest
(`Hash`'s zero value is SHA-256; one other than SHA-256, SHA-384 or SHA-512 is
refused at stage `precondition` with `ErrUnsupported`); a `KDF`
naming Argon2, by type or by an Argon2 cost field, is refused before anything
is written as a `*FIPSMigrationError` at stage `precondition`, matching
`ErrFIPSMigration` and `ErrFIPSNotApproved` and naming the field. A failed
migration matches `ErrFIPSMigration` and unwraps to a `*FIPSMigrationError`
whose `Stage` says where it stopped and whose `State` says what the volume
was left as; called from a FIPS process it fails at `Stage` "precondition"
without touching the device.

## Import a volume

Open the volume read-write and call `MigrateToFIPS` with its passphrase, from
a process that is not in FIPS mode and has already called
`enclave.HardenProcess` ([key custody](../volumes/engineering.md#key-custody-detail)):

```go
v, err := luks2.Open(ctx, "/dev/sdb1")
if err != nil {
	return err
}
defer v.Close()

// pass is the passphrase, held in an enclave.ByteAccess.
res, err := v.MigrateToFIPS(ctx, pass, luks2.MigrateParams{})
if err != nil {
	return err
}
if !res.Complete {
	// A keyslot or digest that FIPS mode cannot run remains.
	log.Printf("FIPS migration incomplete; retained keyslots: %v", res.RetainedNonApproved)
}
```

`Migration.Keyslot` is the approved keyslot the passphrase now opens
(`KeyslotAdded` is false when an existing approved keyslot already did),
`MigratedDigests` the digests rewritten to PBKDF2, and `RemovedKeyslots` the
non-approved keyslots removed.

## Other identifiers of this feature

| Identifier | Meaning |
|---|---|
| `ErrFIPSNotApproved` | The requested algorithm is not approved by the Go Cryptographic Module and the process runs in FIPS mode: Argon2, SHA-1, `aead` integrity, an AES-CBC keyslot area or one whose key is not 256 or 512 bits, or `aes-cbc-essiv:sha256` as the data cipher of a rotation. The keyslot area and rotation refusals match `ErrUnsupported` too |
| `ErrFIPSImportRequired`, `*FIPSImportRequiredError` (`Device`, `Keyslots`, `Digests`) | The refusal of a volume that needs `MigrateToFIPS`; `Keyslots` and `Digests` are `[]NonApprovedKDF` |
| `NonApprovedKDF` (`ID`, `Type`, `Hash`, `Reason`), `(NonApprovedKDF).String()` | One keyslot or digest the policy does not approve, and why |
| `ErrFIPSMigration`, `*FIPSMigrationError` (`Device`, `Stage`, `State`, `Err`) | A failed `MigrateToFIPS` |
| `FIPSMigrationStage`, `StagePreflight`, `StageVerify`, `StageWrite`, `StageRemove`, `StageVerifyWritten`, `(*FIPSMigrationError).MigrationStage()` | The coarse phase a migration stopped in ([engineering.md](engineering.md#exported-surface)) |
| `DefaultKDFSpec() string` | The internal combined spelling of the default (`pbkdf2-sha512` in FIPS mode, `argon2id` otherwise) |

**No CLI verb**: `MigrateToFIPS` is library-only (see [cli.md](cli.md)). No
request/response schema, status code mapping or `scp` permission applies at
any transport. See [volumes/api.md](../volumes/api.md) for the general
Layer 0 statement this folder inherits.
