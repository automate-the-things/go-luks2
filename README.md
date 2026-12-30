# go-luks2

A Go library and command-line tool for LUKS2 disk encryption. Formatting,
keyslots, headers and the dm-crypt mapping are done in process, without
cryptsetup. Volumes interoperate with cryptsetup in both directions.

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

## Status

The project has only pre-releases (`vX.Y.Z-alpha` or `vX.Y.Z-rc.N`) and no
final release. Until `1.1.0`, the API, the CLI and the on-disk choices can
change between any two releases, with no compatibility code.

Releases are listed on the project's
[GitHub releases page](https://github.com/automate-the-things/go-luks2/releases).
The newest has the highest version number; the page's "Latest" label can point
at an older one. See [docs/README.md](docs/README.md#versioning-policy) for
what a version number promises and the compatibility policy.

## Features

What the current code does. [docs/SPEC.md](docs/SPEC.md#features) lists every
feature with its status, including those not finished.

- [Volumes](docs/volumes/): create, open, mount and close a LUKS2 container.
- [Keyslots](docs/keyslots/): up to 32 credentials for one volume, added,
  changed and removed without re-encrypting the data.
- [Keyslot parameters](docs/keyslot-parameters/): a choice of keyslot cipher
  and key size.
- [Recovery keys](docs/recovery-keys/): generated recovery credentials, each in
  its own keyslot.
- [Tokens and key providers](docs/tokens/): header token metadata; unlocking
  with FIDO2 or a helper command (library only).
- [Header](docs/header/): both header copies read, checked and written; the
  primary copy repaired from the secondary.
- [dm-crypt activation](docs/dm-crypt-activation/): an unlocked volume mapped
  to `/dev/mapper/<name>`, with rollback when activation fails.
- [Kernel keyring](docs/kernel-keyring/): the volume key reaches dm-crypt
  through the keyring, never in the device-mapper table.
- [Integrity](docs/integrity/): authenticated volumes, on which a modified
  sector fails to read.
- [Loop devices](docs/loop-devices/): a regular file attached as a block
  device.
- [Filesystems](docs/filesystems/): make, detect, mount and unmount; check,
  repair and inspect from the library only.
- [Wipe](docs/wipe/): crypto-erase of the header and keyslots, or an overwrite
  of the full device.
- [FIPS 140-3 mode](docs/fips/): approved algorithms only, and existing volumes
  moved to approved KDFs (library only).
- [cryptsetup interoperability](docs/cryptsetup-interop/): volumes written by
  either tool open in the other.
- [Key rotation](docs/volumes/architecture.md#key-rotation): a new volume key
  for an inactive volume, resumable after an interruption (library only).

## Install

```bash
go install github.com/jeremyhahn/go-luks2/cmd/luks2@latest   # CLI
sudo install -m 0755 "$(go env GOPATH)/bin/luks2" /usr/local/bin/luks2
go get github.com/jeremyhahn/go-luks2/pkg/luks2               # library
```

`go install` writes to your own Go directory, which `sudo` normally does not
search; the second command copies the CLI to where it does. A CLI installed
this way prints `luks2 version dev`; `go version -m /usr/local/bin/luks2` shows
its version.

Each GitHub release also carries the CLI as `luks-<tag>-linux-amd64` and
`luks-<tag>-linux-arm64`, with their SHA-256 sums in `checksums.txt`. Check the
sum (`sha256sum --ignore-missing -c checksums.txt`), then install the file as
`/usr/local/bin/luks2`. These print their tag for `luks2 version`.

## Requirements

- Linux with device-mapper (`dm-crypt`, and `dm-integrity` for `--integrity`),
  loop devices for file-backed volumes, and kernel keyring support
  (`CONFIG_KEYS`). In a container, seccomp must allow `add_key`, `keyctl` and
  `request_key`; see
  [Kernel keyring](docs/volumes/architecture.md#kernel-keyring).
- Root for anything that creates a mapping, a loop device or a mount. Reading
  or editing the header of a file you own does not need root.
- `RLIMIT_MEMLOCK` headroom of about 1 MiB per concurrent operation. See
  [Key custody](docs/volumes/architecture.md#key-custody).
- 1 GiB of free memory to create or open a keyslot with the default Argon2id
  cost; `--pbkdf-memory` lowers it for a new keyslot.
- `mkfs.ext4`, `mkfs.xfs` or `mkfs.fat` when the CLI's `create` makes a
  filesystem (`ext4`, the default, `xfs` or `vfat`), and `blkid` when `mount`
  is not given `--type`. The rest of the CLI runs no external program.
- `losetup` to detach the loop device `create` attaches to a file, and to
  attach it again.
- The Go version `go.mod` names, to build.

## Quick start

### CLI

The CLI resolves relative paths against the working directory. The library
takes absolute device and container-file paths only.

```bash
# A file-backed volume: creates the file, formats it, attaches a loop
# device, opens it as /dev/mapper/luks-auto and runs mkfs.ext4.
sudo luks2 create /srv/secret.luks 500M ext4
sudo luks2 mount luks-auto /mnt/secret
sudo luks2 unmount /mnt/secret
sudo luks2 close luks-auto
sudo losetup -d "$(sudo losetup -n -O NAME -j /srv/secret.luks)"   # close leaves it attached

# Open the same file again later.
sudo luks2 open "$(sudo losetup -f --show /srv/secret.luks)" secret
sudo luks2 mount secret /mnt/secret
# Tear down as above, with `secret` in place of `luks-auto`.

# A block device: formats only, erasing it; size and filesystem are ignored.
sudo luks2 create /dev/sdb1
sudo luks2 open /dev/sdb1 backup
sudo mkfs.ext4 /dev/mapper/backup
sudo luks2 mount backup /mnt/backup
sudo luks2 unmount /mnt/backup
sudo luks2 close backup
```

`luks2 help` lists every command. Each command's flags and exit codes are in
the [CLI reference](docs/volumes/cli.md) and the `cli.md` of its feature
folder (see [Documentation](#documentation), below).
Scripts and systemd units pass passphrases with `--key-file`; see
[key input](docs/volumes/cli.md#key-input).

### Library

Open the container, format it, unlock it, activate the dm-crypt mapping,
mount a filesystem on it, and tear both down. It erases `/dev/sdb1` and needs
root. `log.Fatal` skips deferred calls, so if it exits after `Activate`, run
`luks2 close backup`. Importing the library changes no
process state, so a program that handles keys must harden itself first, or a
core dump can expose the plain-memory copies a KDF or cipher makes:

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"

	enclave "github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/pkg/dmcrypt"
	"github.com/jeremyhahn/go-luks2/pkg/filesystem"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

func main() {
	// Before any secret exists: no core dumps (RLIMIT_CORE 0) and, on Linux,
	// not dumpable, which also stops a core_pattern that pipes to a handler.
	// A protection missing from the report is as fatal as an error.
	hardening, err := enclave.HardenProcess()
	if err == nil && (!hardening.NotDumpable || !hardening.CoreDumpsDisabled) {
		err = fmt.Errorf("process hardening incomplete: %+v", hardening)
	}
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()

	// Fails at startup, not at the first activation, if the kernel keyring
	// syscalls are blocked.
	if err := dmcrypt.CheckKeyring(ctx); err != nil {
		log.Fatal(err)
	}

	v, err := luks2.Open(ctx, "/dev/sdb1")
	if err != nil {
		log.Fatal(err)
	}
	defer v.Close()

	pass, err := enclave.NewMemory([]byte("correct horse battery staple"))
	if err != nil {
		log.Fatal(err)
	}
	defer pass.Destroy()

	if err := v.Format(ctx, pass, luks2.FormatParams{Label: "backup"}); err != nil {
		log.Fatal(err)
	}

	key, err := v.Unlock(ctx, pass)
	if err != nil {
		if errors.Is(err, luks2.ErrWrongKey) {
			log.Print("wrong passphrase, or the keyslot is damaged")
		}
		log.Fatal(err)
	}
	defer key.Destroy()

	mapping, err := dmcrypt.Activate(ctx, v, key, "backup")
	if err != nil {
		if errors.Is(err, dmcrypt.ErrStillLive) {
			log.Print("activation failed and its rollback did not finish; close the mapping")
		}
		log.Fatal(err)
	}
	defer func() { _ = dmcrypt.Deactivate(ctx, "backup") }()

	if err := filesystem.Make(ctx, mapping.Path(), filesystem.Ext4, filesystem.MakeParams{}); err != nil {
		log.Fatal(err)
	}
	// Mount refuses a mount point that does not exist.
	if err := os.MkdirAll("/mnt/backup", 0o750); err != nil {
		log.Fatal(err)
	}
	if err := filesystem.Mount(ctx, filesystem.MountParams{
		Source: mapping.Path(), Target: "/mnt/backup", Type: filesystem.Ext4,
	}); err != nil {
		log.Fatal(err)
	}
	defer func() { _ = filesystem.Unmount(ctx, "/mnt/backup", 0) }()
}
```

The [volumes engineering guide](docs/volumes/engineering.md) covers the API
by task, the errors to branch on, and key custody; the on-disk format is
[docs/header/architecture.md](docs/header/architecture.md).

## Documentation

[docs/SPEC.md](docs/SPEC.md) is the specification: purpose, boundaries, the
feature table and release criteria. [ROADMAP.md](ROADMAP.md) lists what is
done, in progress and planned. The documentation is one folder per feature; each holds the pages that have content, drawn from architecture,
engineering, CLI, API and user guide. [docs/README.md](docs/README.md) is the
index and the versioning policy.

Last verified: 2026-12-27 against 0d118cf3

| Folder | Contents |
|---|---|
| [docs/volumes/](docs/volumes/) | Create, open, mount, close; packages, key custody, device layer, error model, trust boundaries |
| [docs/keyslots/](docs/keyslots/) | Keyslot structure, KDF, cost inheritance, removal |
| [docs/keyslot-parameters/](docs/keyslot-parameters/) | Keyslot cipher and digest as format parameters |
| [docs/recovery-keys/](docs/recovery-keys/) | Generated recovery credentials |
| [docs/tokens/](docs/tokens/) | Header token metadata, key providers (FIDO2, helper commands) |
| [docs/header/](docs/header/) | On-disk layout, binary header, JSON metadata |
| [docs/dm-crypt-activation/](docs/dm-crypt-activation/) | Mapping an unlocked volume to `/dev/mapper/<name>`; teardown |
| [docs/integrity/](docs/integrity/) | Authenticated segments: dm-crypt over dm-integrity, and what each mode detects |
| [docs/kernel-keyring/](docs/kernel-keyring/) | Handing the volume key to dm-crypt through the kernel keyring |
| [docs/loop-devices/](docs/loop-devices/) | Attaching a file as a block device and detaching it |
| [docs/filesystems/](docs/filesystems/) | Making, checking, detecting, mounting and unmounting filesystems |
| [docs/wipe/](docs/wipe/) | Crypto-erase and full-device sanitization |
| [docs/fips/](docs/fips/) | FIPS 140-3 mode, approved KDFs, importing Argon2 volumes |
| [docs/cryptsetup-interop/](docs/cryptsetup-interop/) | Interoperability with cryptsetup, and where this library is stricter |
| [docs/public-surface-stability/](docs/public-surface-stability/) | Every public surface with its version, and the exported-API gate |
| [docs/sbom/](docs/sbom/) | The license check of every module in the build |
| `docs/plans/` | Implementation plans of complex features; left out of release archives |
| [docs/reference/](docs/reference/README.md) | The standards the code implements |
| [docs/volumes/engineering.md](docs/volumes/engineering.md#test-strategy) | Test tiers, coverage gate, the integration container |
| [`test/internal/labstrings`](test/internal/labstrings/labstrings.go) | What may be published, and the gate that checks it (package documentation) |
| [changelog.d/](changelog.d/README.md) | How changelog entries are written |

## Development

```bash
make ci                # format, vet, lint, security scans, releasability, license check, API diff, unit tests, coverage gate, calibration, build
make integration-test  # integration suite in a scoped container (needs Docker)
make help              # every target
```

## Limitations

- Linux only.
- LUKS2 only. `(*Volume).Header` refuses a LUKS1 header with `ErrNotLUKS2`.
- Keyslot areas are AES. `aes-xts-plain64` is the default;
  `FormatParams.KeyslotCipher` (CLI `--keyslot-cipher`) selects
  `aes-xts-plain`, `aes-cbc-essiv:sha256`, `aes-cbc-plain64` or
  `aes-cbc-plain`. FIPS mode writes AES-XTS only. The data segment cipher is
  passed to dm-crypt as the header declares it.
- Authenticated volumes (dm-integrity under dm-crypt) are formatted with
  `FormatParams.Integrity` (CLI `create --integrity`, block devices only) and
  activated by `dmcrypt.Activate`.
- Reencryption is a key rotation of an inactive volume only:
  `(*Volume).Reencrypt`, resumed by `(*Volume).ResumeReencrypt` or
  `cryptsetup reencrypt --resume-only`; if cryptsetup asks for a repair first,
  run `cryptsetup repair <device>` and then the resume again
  ([steps](docs/volumes/user.md#finish-an-interrupted-key-rotation)). An open
  volume is not reencrypted, and data-shift resilience is refused. The CLI has
  no reencryption command.
- A container that carries a requirement this library does not implement is
  refused for activation with `ErrUnsupportedRequirement`.
- Detached headers are read and their keyslots managed, but not activated.
  See [cryptsetup-interop](docs/cryptsetup-interop/architecture.md).

## License

Apache License 2.0. Author: Jeremy Hahn.
