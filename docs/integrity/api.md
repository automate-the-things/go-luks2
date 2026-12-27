# Integrity — API

> **Status: NORMATIVE** · Last verified: 2026-12-27 against 0d118cf3
> Conflicts with this document are defects. Fix them here first.

The Go API, embedded transport only. Authenticated segments add fields to
existing calls; there is no separate integrity package in the public API.

| Capability | Embedded (Go call) |
|---|---|
| Format an authenticated volume | `(*luks2.Volume).Format(ctx, pass, luks2.FormatParams{Integrity: "hmac(sha256)"}) error` |
| Read the mapping parameters | `(*luks2.Volume).Target(ctx, key) (*luks2.Target, error)`; `Target.Integrity` is set |
| Map it | `dmcrypt.Activate(ctx, v, key, name) (*dmcrypt.Mapping, error)` |
| Unmap it | `dmcrypt.Deactivate(ctx, name) error` |

A program that formats an authenticated volume must link `pkg/dmcrypt`
(import it, or `import _ "github.com/jeremyhahn/go-luks2/pkg/dmcrypt"`):
it registers the data-area formatter from `init`.

## `pkg/luks2` identifiers

| Identifier | Meaning |
|---|---|
| `FormatParams.Integrity string` | `"hmac(sha256)"`, `"hmac(sha512)"` or `"aead"`; empty means a plain segment |
| `FormatParams.Cipher` | With `Integrity`: empty or `"aes-xts-plain64"` for the HMAC types, `"aes-gcm-random"` for `aead` |
| `FormatParams.KeySize` | With `Integrity`: the cipher key alone, in bits, `0`, `256` or `512`. `0` takes 512 for XTS, 256 for GCM. The volume key is this plus the integrity key |
| `Target.Integrity *TargetIntegrity` | Set for an authenticated segment, nil for a plain one |
| `TargetIntegrity.TagBytes int` | The per-sector tag dm-integrity stores: 32, 64 or 28 |
| `TargetIntegrity.Cipher string` | The dm-crypt cipher over the integrity device, e.g. `capi:authenc(hmac(sha256),xts(aes))-plain64`; it replaces `Target.Cipher` in the crypt table |
| `TargetIntegrity.Arg string` | The dm-crypt optional argument, e.g. `integrity:32:aead` |

Volume key sizes that result, in bytes:

| `Integrity` | `KeySize` 256 | `KeySize` 512 or 0 |
|---|---|---|
| `hmac(sha256)` | 64 | 96 |
| `hmac(sha512)` | 96 | 128 |
| `aead` (`aes-gcm-random`) | 32 (also for 0) | refused |

## `pkg/dmcrypt` behavior

`Activate` on an authenticated segment creates `<name>_dif` (dm-integrity)
and then `<name>` (dm-crypt over it). `<name>_dif` must also pass
`ValidateName`: a name longer than 123 bytes (`MaxNameLength`, 127, less
the four of `_dif`) is refused. `Deactivate` removes `<name>`, then `<name>_dif` when its UUID
names the same volume.

## Errors

| Error | When |
|---|---|
| `luks2.ErrUnsupported` | A combination outside the table, a cipher key size it does not take, a journal other than `"none"`, a `key_size` that disagrees with the type, a volume key of the wrong size, pkg/dmcrypt not linked in (`Format`), reencryption of an authenticated segment |
| `luks2.ErrFIPSNotApproved` | `aead` over `aes-gcm-random` in FIPS mode, at `Format` and at unlock |
| `luks2.ErrInvalidArgument` | `KeySize` other than 0, 256 or 512; a label or subsystem too long |
| `luks2.ErrInvalidHeader` | The dm-integrity superblock is damaged (bad magic, unknown version, a size past the segment) or records a tag or block size other than the segment's |
| `dmcrypt.ErrActive` | `<name>_dif` is taken by another activation |
| `dmcrypt.ErrStillLive` | `Deactivate` could not remove `<name>_dif`; the message names the `dmsetup remove` command. Or a failed `Activate` or `Format` could not confirm that a device it created is gone; the message names `dmcrypt.Deactivate` or `dmsetup info` |

`Format` refuses with `ErrUnsupported` or `ErrFIPSNotApproved` before the
device is locked or written. A failure in the data-area pass leaves the header written;
formatting again redoes both.
