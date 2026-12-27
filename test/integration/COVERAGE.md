# Integration test coverage by feature

One row for each feature in [docs/SPEC.md](../../docs/SPEC.md), in the same
order. Paths are relative to this directory unless they start with `pkg/`;
the `pkg/luks2` files listed here build only with the `integration` tag. Unit
tests are named only where a feature has no integration test.

| Feature | Test files | What they check |
|---|---|---|
| volumes | `luks2/workflow_test.go`, `luks2/persistence_test.go`, `luks2/format_test.go`, `luks2/unlock_test.go`, `luks2/info_test.go` | Format, unlock, mount, write, read, unmount and lock. Data survives unlock cycles. Passphrase edge cases, wrong passphrases, open errors, and the header fields a volume reports. |
| | `luks2/unlockreadlock_test.go`, `device/wipelock_test.go`, `pkg/luks2/lockwait_integration_test.go`, `pkg/luks2/lockcompat_integration_test.go`, `pkg/luks2/pinnedpaths_integration_test.go` | cryptsetup and this library wait for, or refuse, each other's device lock, in each state of cryptsetup's lock directory. Writes stay on the locked device when its symlink is retargeted. |
| | `cli/cli_test.go`, `cli/commandparity_test.go`, `cli/commands/commands_test.go`, `cli/destructive_test.go`, `cli/keyinput_test.go`, `cli/mountoptions_test.go` | CLI help, version, argument errors, open, close and info. Prompts before a destructive command and `--force`. Key files read as cryptsetup reads them. Default mount options and the flags that drop them. |
| keyslots | `luks2/keyslotpriority_test.go`, `luks2/keyslotsafety_test.go`, `luks2/argon2interop_test.go`, `kdf/kdfiterations_test.go`, `wipe/wipe_test.go`, `interop/compatmatrix_test.go` | Add, remove, kill, change and wipe a keyslot, and fill 32 keyslots, with cryptsetup on the other side. Keyslot priorities. The last bound keyslot is not removed. Argon2 cost is inherited, and a PBKDF2 count below the floor is raised on a key change. |
| recovery-keys | `interop/compatmatrix_test.go`, `cli/fips_test.go` | A printed recovery key opens the volume in cryptsetup, and its token is exported. A key in the systemd-cryptenroll form opens a cryptsetup volume here. `recovery add` works in FIPS mode. |
| tokens | `luks2/token_test.go`, `header/headervalidation_test.go`, `interop/compatmatrix_test.go` | Add, set, update, import and remove tokens. FIDO2 and TPM2 members survive a header round trip. A token that names a missing keyslot is refused. No integration test runs a key provider's helper program; the unit tests in `pkg/keyprovider` do. |
| header | `luks2/header_test.go`, `header/headervalidation_test.go`, `interop/headercopies_test.go`, `interop/luks114_test.go`, `interop/compatmatrix_test.go`, `pkg/luks2/canonicalconformance_integration_test.go` | Header round trip. The validator accepts headers cryptsetup writes and refuses headers cryptsetup refuses. The written header matches cryptsetup's apart from random and digest fields. A torn copy still unlocks and is repaired. Header backup and restore. LUKS2 1.1.4 fields. |
| dm-crypt-activation | `dmcrypt/activation_test.go` | Activate, write, read, look up and deactivate a mapping. Name errors and concurrent activations. A failed table load leaves no mapping, node or keyring entry. An interrupted reencryption and an unbound keyslot do not activate. |
| kernel-keyring | `keyring/keyring_test.go`, `dmcrypt/activation_test.go` | A `logon` payload cannot be read back. Entries go to the session keyring and are updated, resolved and released. The live table names the key by reference, and no session entry remains after activation. |
| loop-devices | `loop/loopdev_test.go` | Attach, find (also through a symlink) and detach a loop device. Immediate and deferred release. Concurrent attaches get distinct devices. Detach refuses a device that now backs another file. |
| filesystems | `filesystem/filesystem_test.go`, `filesystem/mount_test.go` | Make, inspect, check and repair ext4 and XFS; an XFS check writes nothing. Labels and errors. Mount, read-only mount, type detection and unmount. |
| wipe | `wipe/wipe_test.go`, `device/wipelock_test.go`, `cli/cli_test.go` | Header, full, multi-pass, random and trim wipes, with the result read back. Crypto-erase zeroes both headers and the keyslots area, and a restored header does not open. A device in use or mounted is refused. The CLI wipe can be canceled or confirmed. |
| fips | `cli/fips_test.go`, `interop/fipsimport_test.go`, `interop/keyslotparams_test.go` | With `fips140=only`, the CLI writes PBKDF2-SHA512 keyslots that cryptsetup opens and refuses Argon2id. Migrating a cryptsetup volume leaves its ciphertext unchanged, and both tools read the same data after it. A process with `fips140=only` maps the migrated volume on the kernel; one more test of that process stubs the device-mapper step. |
| cryptsetup-interop | `interop/compatmatrix_test.go`, `interop/headercopies_test.go`, `interop/luks114_test.go`, `interop/sha1af_test.go`, `pkg/luks2/canonicalconformance_integration_test.go` | Each tool opens the other's formats, reads the same data and uses a key the other added. Keyslot, token and header operations in both directions. SHA-1 keyslots and converted LUKS1 volumes. |
| release | none | No integration test. |
| integrity | `interop/compatmatrix_test.go`, `interop/luks114_test.go`, `interop/zeropassfailure_test.go`, `cli/destructive_test.go` | Volumes with integrity open in both tools with the same data. A changed data byte or tag byte reads as an I/O error. An older copy written back is not detected, and a test records that limit. A failed or canceled zero pass leaves no mapping. |
| online-key-rotation | `interop/reencrypt_test.go` | Inactive volumes only: this library resumes a reencryption cryptsetup only initialized or was killed in, cryptsetup resumes one this library canceled, and a finished rotation opens in cryptsetup under every passphrase. No integration test rotates the key of an open or mounted volume. |
| public-surface-stability | none | No integration test of its own. Unit tests cover it: `test/tools/apidump/surface_test.go` (the exported API), `internal/cli/surface_test.go` and `internal/cli/exit_test.go` (the command), `pkg/luks2/tokengolden_test.go` and `pkg/keyprovider/tokengolden_test.go` (token JSON), and `pkg/luks2/releaseimage_test.go` (volumes of earlier releases). |
| keyslot-parameters | `interop/keyslotparams_test.go`, `interop/compatmatrix_test.go` | A non-default keyslot cipher opens in both directions. The migrated digest is PBKDF2 with SHA-512, and the volume opens in both tools. |
| sbom | none | No integration test. |
| docs-match-main | none | No integration test. |
| maintenance | none | No integration test. |

## Tests of the suite itself

These check the test fixtures, not a feature:

- `luks2/volumename_test.go`: every mapping name is scoped to the run.
- `loop/main_test.go`, `luks2/runvolume_test.go`: the suite's temporary root.
- `pkg/luks2/formattedloop_integration_test.go`: the kernel releases a fixture
  loop device when the test process is killed.
- `test/internal/harness/system_integration_test.go`: cleanup of a mapping and
  a loop device left by a test.
