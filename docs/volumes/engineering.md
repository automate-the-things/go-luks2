# Volumes — engineering

> **Status: NORMATIVE** · Last verified: 2026-12-23 against ffd751c; the key
> rotation sections 2026-12-28 against 87bb6f58.
> The container flag table follows `test/tools/docker-run`'s `privileges`;
> its measurements were not re-run.
> Conflicts with this document are defects. Fix them here first.

The implementation contract for the volume lifecycle: create, unlock, mount,
close. Keyslot/recovery-key/token/header/wipe/FIPS contracts live in their own
folders and are linked from here, not repeated.

## Exported surface

### `*Volume` (`pkg/luks2`)

```go
type Volume struct{ /* unexported */ }
type Option func(*options)
func WithReadOnly() Option
func WithLockWait(d time.Duration) Option
func Open(ctx context.Context, path string, opts ...Option) (*Volume, error)
func (v *Volume) Path() string
func (v *Volume) Close() error

func (v *Volume) Format(ctx context.Context, pass enclave.ByteAccess, p FormatParams) error
func (v *Volume) Unlock(ctx context.Context, pass enclave.ByteAccess) (*Key, error)
func (v *Volume) UnlockKeyslot(ctx context.Context, keyslot int, pass enclave.ByteAccess) (*Key, error)
func (v *Volume) UnlockWithProvider(ctx context.Context, p KeyProvider) (*Key, error)
func (v *Volume) UnlockWithVolumeKey(ctx context.Context, vk enclave.ByteAccess) (*Key, error)
func (v *Volume) Target(ctx context.Context, key *Key) (*Target, error)
func (v *Volume) Erase(ctx context.Context) error
func (v *Volume) Reencrypt(ctx context.Context, key *Key, p ReencryptParams) (*Key, error)
func (v *Volume) ResumeReencrypt(ctx context.Context, pass enclave.ByteAccess, p ReencryptParams) (*Key, error)
```

`(*Volume).Header`/`SecondaryHeader`/`RestorePrimaryHeader`/
`ReplacePrimaryHeader` are [header](../header/engineering.md)'s contract;
`AddKeyslot`/`ChangeKeyslot`/`RemoveKeyslot` are
[keyslots](../keyslots/engineering.md)'s; `AddToken`/`SetToken`/`RemoveToken`/
`Enroll` are [tokens](../tokens/engineering.md)'s; `AddRecoveryKey` is
[recovery-keys](../recovery-keys/engineering.md)'s; `MigrateToFIPS` is
[fips](../fips/engineering.md)'s.

### Passphrase policy (`pkg/luks2`)

```go
const (
	MinPassphraseLength = 8
	MaxPassphraseLength = 512
)
func ValidatePassphrase(pass enclave.ByteAccess) error
```

A credential this package enrolls must be `MinPassphraseLength` to
`MaxPassphraseLength` bytes, inclusive. That covers the passphrase given to
`Format`, the new passphrase of `AddKeyslot` and `ChangeKeyslot`, and the
credential a `KeyProvider` returns to `Enroll`, and each of them runs the
check itself. `ValidatePassphrase` exports the same check so that a caller
can refuse a passphrase before it asks for anything else. Nothing in the
module calls it. It borrows `pass` for the length check alone and leaves it
usable. It returns `nil` for a passphrase within the policy, and reports
every failure as an `*Error` whose `Op` is `ValidatePassphrase`: a
passphrase shorter than `MinPassphraseLength` (8 bytes) or longer than
`MaxPassphraseLength` (512 bytes) has kind `ErrInvalidCredential`, and a
destroyed enclave has kind `ErrProtectedMemory`; `errors.Is` matches either
kind.

A credential presented to open an existing keyslot is not held to this
policy: anything from 1 byte to 8 MiB is accepted, so a short passphrase or a
key file that cryptsetup enrolled still opens. `AddRecoveryKey` also uses
`MaxPassphraseLength`, refusing a recovery-key length whose rendering would
be longer than that.

### Activation, loop, filesystems (separate packages)

```go
func dmcrypt.Activate(ctx context.Context, v *luks2.Volume, key *luks2.Key, name string) (*Mapping, error)
func dmcrypt.Deactivate(ctx context.Context, name string) error
func dmcrypt.Lookup(ctx context.Context, name string) (*Mapping, error)
func dmcrypt.CheckKeyring(ctx context.Context) error

func loop.Attach(ctx context.Context, file string) (*Device, error)
func loop.Find(ctx context.Context, file string) (*Device, error)
func loop.Lookup(ctx context.Context, path string) (*Device, error)
func (d *loop.Device) Detach(ctx context.Context) (loop.DetachState, error)
func (d *loop.Device) BackingFile() string

func filesystem.Make(ctx context.Context, device string, t Type, p MakeParams) error
func filesystem.Check(ctx, device, t) (CheckResult, error)
func filesystem.Repair(ctx, device, t) (CheckResult, error)
func filesystem.Mount(ctx context.Context, p MountParams) error
func filesystem.Unmount(ctx context.Context, target string, flags UnmountFlags) error
func filesystem.IsMounted(ctx context.Context, target string) (bool, error)
func filesystem.DeviceMounted(ctx context.Context, major, minor uint32) (bool, error)
func filesystem.Inspect(ctx context.Context, device string) (*Info, error)
func filesystem.Detect(ctx context.Context, device string) (Type, error)
func filesystem.Supported() []Type
```

`loop.Device.BackingFile` is the absolute path of the file the device is
attached to, or `""` for a device from `loop.Lookup` that is attached to
nothing. `Detach` returns `loop.Released` once the release is observed, or
`loop.Deferred` when the kernel accepted the request but something (a mount, a
dm-crypt mapping) still holds the device: that is a success, as it is for
`losetup -d`, and the device is released when its last user goes away. Its
sentinels:

| Sentinel | Meaning |
|---|---|
| `loop.ErrNotFound` | `Find`: no loop device is attached to the file |
| `loop.ErrDetachIncomplete` | The detach was accepted but neither a release nor the kernel's autoclear flag was observed before the wait expired |
| `loop.ErrNodeAbsent` | The kernel allocated a loop device but its `/dev` node did not appear in time. The allocation succeeded; this is not "no loop devices available" |
| `loop.ErrDeviceReassigned` | `Detach` refused: the device is now backed by a different file |

Full signatures, including every params struct field, are the packages'
own: `go doc` on `pkg/luks2`, `pkg/keyprovider`, `pkg/loop` and
`pkg/filesystem`. `pkg/dmcrypt` is specified in
[dm-crypt-activation/engineering.md](../dm-crypt-activation/engineering.md),
`pkg/loop` in [loop-devices/engineering.md](../loop-devices/engineering.md),
and `pkg/filesystem` in [filesystems/engineering.md](../filesystems/engineering.md#exported-surface).

`make api-diff` (`test/tools/apidump` against
`baseline/disposition-luks2.tsv`) checks that every export recorded in
`baseline/luks2.tsv`, the earlier `pkg/luks2` surface, is where its disposition row
says: `KEEP` rows still exported, `RENAME`/`MOVE`/`UNEXPORT`/`DELETE` rows
gone under the old name. It also compares every package under `pkg/` with its
listing in `test/tools/apidump/surface`, and fails on an export that was
removed, changed or added without being recorded there; and it runs the golden
tests for the CLI surface, the token JSON and the images earlier releases wrote.
`make api-baseline` records a deliberate change to the API, the CLI surface or
the token JSON; it does not touch the release images.

A second gate, `TestEveryPkgExportIsNamedInAFeatureDoc`
in `test/tools/apidump` (`apidump documented`), checks the docs; the unit tests
run it on every push. Every exported constant, variable, function, type and
method of every package under `pkg/` must be named in a feature doc: a `*.md`
in a `docs/<feature>/` directory that has an `api.md`; a directory without one does not count.
Only code counts, meaning inline code spans and fenced blocks, never prose,
and only whole identifiers: `OpenVolume` does not name `Open`. A top-level
identifier is covered by its own name. A method is covered by `Type.Method`,
or by `Method` in a doc whose code also names `Type`. Struct fields and
interface methods are not checked on their own. An export that no doc should
name is listed, with its reason, in `test/tools/apidump/doc-exceptions.tsv`.
The gate also fails on an exception whose export is gone or that a doc now
names.

## Invariants

- **Lock order is a type property.** `internal/device/lock.go` implements
  it: `Pinned` is the opened descriptor; `Pinned.Lock(ctx, mode, ...)` takes
  the node flock then the cryptsetup lock and returns `*Locked`;
  `Locked.Claim(ctx, ...)` returns `*Claimed` by reopening the locked
  descriptor's own `/proc/self/fd/N` entry, so the claim targets the locked
  inode by construction. A claim is reachable only from a `*Locked`, so it
  cannot precede the lock. Every `*Volume` write method goes through it
  (`v.lockFor(ctx, device.LockExclusive)`, then `locked.Claim` where an
  O_EXCL write is needed: `volume.go`'s `lockFor` and `format.go`'s
  `Format`).
- **No lock is held between calls** on the `*Volume` handle: each method
  takes its lock, does its I/O and releases it before returning.
- **Concurrency.** `Volume` is safe for concurrent use through an internal
  `sync.RWMutex` (`v.mu`; shared for reads, exclusive for writes), with
  `KeyProvider.Passphrase` called before the mutex or any file lock is taken
  (go-style's rule on locks around external code).
- **The volume key is a capability, not a byte slice.** `*luks2.Key` (alias
  of `volkey.Key`) is obtained by unlocking (`Unlock`, `UnlockKeyslot`,
  `UnlockWithProvider`, `UnlockWithVolumeKey`) or as the new key of a finished
  rotation (`Reencrypt`, `ResumeReencrypt`), is bound to the volume, and
  records the keyslot it came from (`-1` for a supplied key and for the key
  `Reencrypt` returns). Mutations that
  need it (`AddKeyslot`, `ChangeKeyslot`, `AddRecoveryKey`, `Enroll`,
  `Reencrypt`)
  re-verify it against the digest under the exclusive lock, because the
  header may have changed since `Unlock`. Its bytes are not exported:
  `volkey.Borrow` is reachable only inside the module, so `dmcrypt` can hand
  the key to the keyring and no consumer can extract it.
- **`ctx` comes first.** Every exported function that does I/O on a
  device, takes a file lock, runs a KDF or runs an external program takes
  `ctx context.Context` as its first parameter. Functions that work only on
  in-memory values do not (`Path`, `NewRecoveryKey`, `ParseRecoveryKey`,
  `ValidatePassphrase`, `FormatParams.Validate`, `KDFParams.Validate`,
  `filesystem.Supported`, the `Header` accessors), and two methods keep a
  standard-library interface's signature: `Volume.Close` (`io.Closer`) and
  `RecoveryKey.WriteTo` (`io.WriterTo`, onto the caller's writer).
- **Waits run on an injected clock.** Lock polling, retry backoff and a
  helper's exit grace period wait on a timer from an `internal/clock.Clock`; `time.Sleep` is refused by
  `forbidigo`. A caller's deadline arrives only through `ctx.Done()`, never
  by reading `ctx.Deadline()`, so a test drives every wait with
  `clock.Fake` and stays deterministic.

## Cancellation

Every method that does I/O, takes a lock or runs a KDF takes a `ctx`, and
observes it only where stopping leaves the device consistent:

| Blocking point | How `ctx` is observed |
|---|---|
| Node flock and cryptsetup lock | Polled with backoff on the clock (`internal/device/lock.go`, `cryptsetuplock.go`). The budget is `WithLockWait` (default `DefaultLockWait`); running out is a `*LockTimeoutError`, a cancellation is an `*Error` whose `Kind` is `ctx.Err()` |
| KDF (PBKDF2, Argon2) and PBKDF2 calibration | Not interruptible. `ctx` is checked before each derivation and each calibration probe; a derivation that finishes after a cancellation has its output destroyed and the cancellation is returned (`internal/kdf/kdf.go`, `calibration.go`) |
| Keyslot, token, header and FIPS-migration writes | Checked only before each write step: the keyslot-area write, the header write, the keyslot-area wipe (`volumeSys.keyslotWriteStep`, `pkg/luks2/keyslotdevice.go`). Once `AddKeyslot` or `ChangeKeyslot` has written its keyslot area, the rest of the transaction runs under `context.WithoutCancel` to its next consistent state, so no area holding a wrapped volume key is left unnamed by the header (`pkg/luks2/keyslot.go`) |
| Rollback of a written keyslot | Always under `context.WithoutCancel`: a keyslot that was written and could not be proved to open is taken back out whether or not the caller is still waiting |
| Key rotation | Checked between hot zones; a zone, once begun, runs to its post-zone header under `context.WithoutCancel` (`reencryptRun`, `pkg/luks2/reencrypt.go`). See [Offline reencryption data path](#offline-reencryption-data-path) |
| Header-copy repair on read | One write step, never canceled (`repairHeaderCopies`) |
| `Format` random fill, header wipe | Checked per 64 KiB chunk; a canceled fill names the bytes written in `Detail` (`writeRandom`, `zeroRange`) |

## Error semantics

One struct, `errs.Error{Op, Path, Kind, Detail, Err}` (internal/errs),
aliased as `luks2.Error`. `Kind` is never nil (a public `Err*` sentinel, or
`context.Canceled`/`context.DeadlineExceeded`) — enforced for every
`errs.Error` literal in `pkg/` and `internal/` by a static go/ast check
(`test/makefile`'s `TestKindIsNeverNil`), with no allowlist. `Detail` carries
the human-readable reason.

`ErrInvalidArgument`, `ErrInvalidCredential` and `ErrIO` are module-wide
kinds with no single owner below the public API: defined once in
`internal/errs` and re-exported by value from `luks2` (`pkg/luks2/errors.go`,
`ErrInvalidArgument = errs.ErrInvalidArgument`). The shared device kinds are
defined once in `internal/device` the same way: `ErrNotFound`, `ErrInUse`,
`ErrChanged` and `ErrCacheStale`, which `luks2` re-exports as
`ErrDeviceNotFound`, `ErrDeviceInUse`, `ErrDeviceChanged` and
`ErrDeviceCacheStale`, and `ErrPermissionDenied`, `ErrLockContended` and
`ErrMetadataLockUnavailable`, which keep their names. `pkg/wipe` re-exports
four of them: `ErrInUse` and `ErrChanged` under the other names `ErrDeviceInUse`
and `ErrDeviceChanged`, and `ErrPermissionDenied` and `ErrLockContended` under
their own (`pkg/wipe/errors.go`). Errors are typed only: `forbidigo` in
`.golangci.yml` refuses `fmt.Errorf` everywhere but `_test.go` files and
`test/`, and `errors.New` everywhere but a package's `errors.go`, where its
sentinels are declared.

A package's internals return an `*errs.Error` with `Kind` set and `Op`
empty. Its exported entry points pass the result through `errs.At` on the
way out, which fills the package prefix, `Op` and `Path` only where they
are still empty and returns any other error unchanged, so an error that
crosses two boundaries keeps the inner one's `Op` and is never wrapped a
second time. `Error()` prints `<pkg>: <Op> <Path>: <kind>[: <Detail>][: <Err>]`
and names the package once, dropping the sentinel's own prefix
(`internal/errs`, `(*Error).Error`); an `*Error` that never passed through
`errs.At` (`RecoveryKey.WriteTo`'s, for one) prints only
`<kind>[: <Detail>][: <Err>]`. A canceled or expired context is reported
with `Kind` set to `ctx.Err()` (`errs.KindOf` carries it through a wrapper),
so `errors.Is(err, context.DeadlineExceeded)` holds.

A few struct types still carry data a caller needs programmatically rather
than folding into `Kind` + `Detail` alone: `LockTimeoutError{Path, Waited,
Attempts, Err}` (device.LockTimeoutError, aliased), `KDFCostError{Param, Value,
Min, Max}` (one type for both KDFs' cost bounds; `Is` reports
`ErrInvalidArgument`), `KDFCalibrationError`, `FIPSImportRequiredError` and
`FIPSMigrationError`. A keyslot or unlock refusal has no type of its own: it
is a plain `*Error`, with `ErrKeyslotNotFound` (or whatever the refusal
classifies as) in `Kind` and the keyslot id or step folded into `Detail`.

Two sentinels belong to the `*Volume` handle itself. Each reaches the
caller as an `*Error` whose `Kind` is the sentinel and whose `Op` is the
method that refused, and neither touches the device:

| Sentinel | Returned when |
|---|---|
| `ErrClosed` | Any method except `Path` and `Close` is called after `Close`. `Close` itself is idempotent and returns `nil` the second time |
| `ErrReadOnly` | A method that writes (`Format`, `Erase`, `AddKeyslot`, `ChangeKeyslot`, `RemoveKeyslot`, `AddToken`, `SetToken`, `RemoveToken`, `Enroll`, `AddRecoveryKey`, `RestorePrimaryHeader`, `ReplacePrimaryHeader`, `MigrateToFIPS`, `Reencrypt`, `ResumeReencrypt`) is called on a `Volume` opened with `WithReadOnly`. A closed handle is checked first, so it reports `ErrClosed`. `ResumeReencrypt` refuses parameters other than `Progress` before either check, with `ErrInvalidArgument` |

No "wrong passphrase" error exists: with an unauthenticated keyslot cipher a
wrong passphrase and damaged key material look the same, so both match
`ErrWrongKey`.

A sentinel exists only where a caller can act on it differently (a remedy, a
retry, an exit code, a prompt). The narrower refusals (a bad size, a
too-short passphrase, an unsupported cipher) are `ErrInvalidArgument`,
`ErrInvalidCredential` or `ErrUnsupported` with the detail in `Detail`
(recorded beside the sentinels in `pkg/luks2/errors.go`); `make api-diff`
checks the exported set.

## Configuration

Operations take their required operands positionally plus one params
struct, and the zero value of a params struct means library policy
(`FormatParams`, `KDFParams`, `KeyslotParams`, `MigrateParams`,
`filesystem.MakeParams`, `filesystem.MountParams`, `wipe.Params`). No exported
function or method takes a boolean argument. Constructors take functional options instead
(`Open` with `WithReadOnly` and `WithLockWait`).

| `FormatParams` field | Zero means |
|---|---|
| `Cipher` | `DefaultCipher` (`aes-xts-plain64`) |
| `KeySize` | `DefaultKeySize` (512 bits); 256 bits for `aes-gcm-random` |
| `Hash` | `DefaultHash` (SHA-256) |
| `SectorSize` | `DefaultSectorSize` (512) |
| `MetadataSize` | 16 KiB header area |
| `KDF` | `DefaultKDFType()`: PBKDF2-SHA512 in FIPS mode, Argon2id otherwise |
| `Integrity` | No authenticated segment. `hmac(sha256)` or `hmac(sha512)` over `aes-xts-plain64`, or `aead` over `aes-gcm-random`, makes one; `KeySize` stays the cipher key, and the volume key is the cipher key followed by the integrity key |

`filesystem.MountParams` carries source, target, type,
mount flags and data string. An empty type is detected with `blkid`;
otherwise there is no default mount beyond what the kernel itself defaults.

## Persistence

The on-disk schema (binary header, JSON metadata, keyslots area layout) is
[header](../header/engineering.md)'s contract, not repeated here. What belongs
to the volume lifecycle specifically: `Format` writes both header copies and
fills the rest of the 16 MiB header region with random bytes, so the
allocation (not the content) of a new container is fixed at format time; the
data area is left as it was, except for an authenticated segment.

With `FormatParams.Integrity` set, `Format` writes the header as cryptsetup
2.7 does (segment `integrity` member with `type`, `journal_encryption` and
`journal_integrity` `none`, no `key_size`; keyslot and digest over the
combined key; a 512-bit keyslot area key) and then formats the data area as
luksFormat does: it zeroes the first 4096 bytes of the segment, loads an
eight-sector dm-integrity table so the kernel writes the superblock
(`INTEGRITY_format`, lib/integrity/integrity.c), activates the stacked
dm-integrity and dm-crypt pair under a temporary name, writes zeros over the
whole top device in 1 MiB chunks so every sector carries a valid tag
(`crypt_wipe_device`, lib/setup.c), and tears both mappings down. ctx is
checked between chunks. A failure removes whatever mapping was created; the
header stays, and formatting again redoes both. The pass runs after `Format`
has released the volume's lock and needs `pkg/dmcrypt` linked in (otherwise
the params are refused with `ErrUnsupported`): `pkg/dmcrypt` imports
`pkg/luks2`, so it registers the pass through `internal/integrity`. A header-only wipe (crypto-erase) is
[wipe](../wipe/engineering.md)'s contract.

## Test strategy

**Unit** (`make test-unit`): the rootless core (`pkg/luks2`) makes format,
unlock and close real against temp files at minimum legal KDF cost; no
device-mapper or loop-device mock. Root-only paths (device-mapper, loop,
mount) are covered by the unit tier's fakes plus the combined tier below.
`pkg/luks2` is held to a 90% floor in the combined tier (`coverage-floors.txt`);
race-detected unit runtime has a 240 s budget on the CI runner
(`UNIT_TEST_TARGET`) and a 10-minute hard ceiling.

**Integration** (`make integration-test`, build tag `integration`, run in the
devcontainer): the full create → open → mount → unmount → close → detach
cycle against real loop devices, device-mapper and the kernel keyring, plus
the cryptsetup two-way compatibility matrix
([cryptsetup-interop](../cryptsetup-interop/engineering.md)).

**Fault injection**: the seam-var enforcement test (no package-level mutable
`var` of func/interface type outside `errors.go`) is on and enforcing for
every package under `pkg/` and `internal/`, `pkg/luks2` included, with no
exceptions (`test/makefile/seamvars_test.go`). The seams live in
the unexported `volumeSys` each `*Volume` carries, so a test builds a `Volume`
with its own `volumeSys` and shares no func or interface seam through package
state. The check does not report package variables of other types:
`reencryptTestMaxHotzone` in `pkg/luks2`, which is a variable for tests, and
the `dataFormatter` hook in `internal/integrity`,
which `pkg/dmcrypt` registers.

Integration tests live under `test/integration/<package>/`, except
`test/internal/harness/system_integration_test.go` and five white-box files in
`pkg/luks2` (`canonicalconformance_integration_test.go`,
`formattedloop_integration_test.go`, `lockcompat_integration_test.go`,
`lockwait_integration_test.go` and `pinnedpaths_integration_test.go`).
`formattedloop_integration_test.go` tests `formattedLoop`, the loop device helper that
three of the others share. Each of the other four overrides a `volumeSys` field that
no exported API may carry: `cryptoRand`, `newUUID` and `digestIterationsFor`
for byte-for-byte conformance against a cryptsetup-written image,
`calibratedCountFloor` for a cheap KDF cost in a real-cryptsetup lock test,
`lockHeld` to act while a lock is being waited for, and the open seam that
retargets a symlink the instant it is first opened
(`relinkAfterFirstOpen`). They keep the `integration` build
tag, so they run in the container with the rest of the suite. A test
qualifies for the exception only if its hook is a correctness- or
security-relevant seam of this package that no exported API could carry
without handing it to every caller.

The rest of this section is the project-wide test infrastructure, kept here
because `volumes/` owns the device layer the integration tier runs against.
It is the only copy: the other feature folders' test-strategy sections link
here rather than restate it.

```bash
make test-unit          # unit tests, -race, per-package coverage profiles
make test-unit-norace   # the same legs and profiles without -race (not run by CI)
make coverage-gate      # refuse unit coverage below any package's floor
make ci                 # format, vet, lint, security, releasability and API gates, test-unit, coverage-gate, test-calibration, build
make integration-test   # integration suite as the devcontainer's compose service (Docker)
make ci-full            # ci, then the container and the combined coverage gate
```

Unit tests need no root, devices or network. The integration suite needs a real
kernel (loop devices, device-mapper, the kernel keyring, mounts), so it runs in
a container with the privilege set below. `make integration-test` starts it as the `integration` service of
`build/docker/devcontainer/compose.yaml`; the narrower targets under "Running
part of the suite" start it through `test/tools/docker-run`.

### Coverage

Every package is held to 90%, per package and exactly: 89.99% fails, and an
aggregate above 90% does not excuse a package below it. Floors are in
`coverage-floors.txt`; the gate is `test/tools/covergate`.

| Tier | Measured by | Gated in |
|---|---|---|
| `unit` | `make test-unit-shard` in CI (three `-race` shards), `make test-unit` locally: every package from `go list ./...`, default tags | CI's `Race` jobs and `make ci` |
| `combined` | `make coverage-combined` inside the container: unit plus integration, with `-coverpkg` over the packages `coverage-floors.txt` lists as `combined` | CI's `Integration coverage` job and `make ci-full` |

`pkg/luks2`, `pkg/dmcrypt`, `pkg/filesystem`, `pkg/loop`, `internal/dm`,
`internal/keyring` and `test/internal/harness` are held to 90% in the combined
tier, because part of each only runs against a real kernel. Each also has a unit floor at its measured level. Every other package
is held to 90% in the unit tier. The gate
also fails on a missing or unreadable profile, a package with no floor, a floor
for a package that no longer exists, and a package held to 90% in no tier.

### Unit runtime and race coverage

`go test -race ./pkg/luks2` has a budget of 240 s on the CI runner
(`UNIT_TEST_TARGET`, printed against the measured time) and a hard ceiling of
10 minutes (`UNIT_TEST_TIMEOUT`). Both are Makefile variables CI reads through
`make test-unit`, in the `Race` jobs.

The race detector covers the default-tag build of every package in the `Race`
jobs, which also gate unit coverage. The `integration`-tagged tests run in the container
without `-race`. The jobs, their triggers and the one required check,
`CI Gate`, are defined in `.github/workflows/ci.yml`, an instance of the shared
CI template. `make vet` vets both the default and `integration`
configurations; a new build tag needs its own vet leg.

### The integration container

`docker run --privileged` grants every capability, disables seccomp and
AppArmor, and exposes the host's whole `/dev`. The suite does not use it. The
narrowest set that was measured to work lives in one place, the `privileges`
function in `test/tools/docker-run`, and a unit test pins it flag by
flag. The compose service `make integration-test` and CI use carries the same
set and nothing more, and a second unit test fails when the two differ.

Each row was measured on Linux 6.17 with Docker 29.1.3 by removing that one
item and running the lifecycle the suite performs (loop attach, `luksFormat`,
`luksOpen`, `mkfs.ext4`, `mount`, close, detach):

| Given | Why | First thing that breaks without it |
|---|---|---|
| `--cap-add SYS_ADMIN` | device-mapper ioctls | `luksOpen` (`DM_DEV_CREATE`) |
| `--cap-add MKNOD` | `/dev` is a bare tmpfs; loop and dm nodes are created in it | every `mknod`, `EPERM` |
| `--cap-add SETUID`, `--cap-add SETGID` | the lock-directory tests run cryptsetup and go-luks2 as uid 1000 in the disk group, a real setuid/setgid child | `setresuid`, `EPERM` |
| `--cap-drop ALL` | nothing else in Docker's default set is used | nothing |
| `--security-opt seccomp=test/integration/seccomp.json` | `add_key`, `keyctl`, `request_key` | every keyring test |
| `--security-opt apparmor=unconfined` | `docker-default` denies `mount(2)` | `mount` |
| `--device /dev/mapper/control` | dm ioctl interface | `dmsetup` and the host-state guard |
| `--device /dev/loop-control` | `LOOP_CTL_GET_FREE` | loop attach |
| `--device-cgroup-rule 'b 7:* rwm'` | opening loop devices | attach, `EPERM` |
| `--device-cgroup-rule "b <dm major>:* rwm"` | opening the mappings created | opening `/dev/mapper/<name>` |

The dm major is read from `/proc/devices` at run time because it is allocated
dynamically; a wrong one yields a container that creates a mapping and cannot
open it.

Seccomp is the constraint, not capabilities. Docker's default profile denies the keyring
syscalls whatever capabilities are added; with the custom profile they work
with none. `test/integration/seccomp.json` is Docker's default profile
(`github.com/moby/profiles/seccomp v0.1.0`) byte for byte plus one allow block
for those three calls. Its header gives the sha256 and how to re-fetch it.
`seccomp=unconfined` would also work and is not used.

AppArmor is off because `docker-default` denies `mount(2)` and loading a
custom profile would mean changing the CI host.

### What the container does not isolate

Device-mapper and loop devices are not namespaced. `dmsetup ls` in the
container lists every mapping on the host, and the cgroup rules allow opening
any loop device and any dm mapping. What keeps the suite off other devices is
`test/internal/harness`: it records every loop device and mapping, with the one
exception below, in a host-side ledger
before creating it, removes only what it recorded, and never sweeps. Treat the
state directory as part of that boundary. A loop device is recorded by the run
root its backing file sits under, which is recorded before any test runs, and
`SetupLoopDevice` refuses a file outside it. A mapping is recorded under the
identity derived from its header before it is activated
(`Ledger.ActivateRecordedAhead`). `TestEveryLoopDeviceAndMappingIsRecordedFirst`
fails on a test under `test/integration` or `pkg/` that creates either any
other way, except the functions it names with a reason.

The exception is `formattedLoop` in `pkg/luks2/pinnedfixtures_test.go`. `pkg/luks2`
cannot import the harness, so no ledger records its loop devices. They release
themselves instead: `formattedLoop` sets the autoclear flag and holds a descriptor
on the device for the whole test, and the kernel detaches the device when that
descriptor closes, at the test's cleanup or when the process is killed. A
process killed in the short time between attaching the device and setting the
flag still leaves it attached; an operator then clears it as described below.

The state directory is opened once and checked through that
handle, and every ledger read, lock, write and delete goes through the same
handle. A run's temp root is named `go-luks2-run-<run id>-<n>`, and the reaper
detaches loop devices under a recorded root only when its name carries the id
of the run that recorded it. A ledger written before run ids were recorded has a
root with no run id. If loop devices are still backed under it, the reap fails and keeps the
ledger, because they may belong to a live run. Once no integration run is live,
detach them by hand (see below) and delete the ledger.

The entrypoint reaps the previous run's recorded state, then refuses to run if
`dmsetup` is missing, the inventory fails, or a mapping already carries this
container's scope (every name the suite creates is
`<base>-<container scope>-<run id>`). Mappings that belong to the host, such as
an LVM root, or to other containers do not block a run.

### A device no ledger recorded is an operator's job, not this repository's

The reaper removes only what a ledger recorded and only while the live device
still carries the recorded identity. A loop device or mapping that no ledger
names, from an older run, another branch or another process, is cleared by an
operator, one device at a time, after attributing it:

```bash
losetup -a              # find the backing file; attribute the device
losetup -d /dev/loopN   # detach the one you attributed
```

This is a requirement, not a gap. Ownership is never inferred from
appearance: a path prefix, a deleted backing file or an absence of holders all
match devices that belong to someone else. The refusals in
`test/internal/harness/system.go` and `test/tools/luks2-testreap` are deliberate.
Do not add a sweep.

### Running part of the suite

```bash
make docker-test-specific TEST=TestSHA1AFVolumesMapTheSameDataOnTheKernel
make integration-test-luks2   # test/integration/<name>/ for any package named in the Makefile's PKG_<name>
make integration-test-cli

# A shell under the suite's privilege set
make docker-run-bin
ITEST_ID=debug make docker-build-integration
IMAGE=go-luks2-integration-test:debug build/docker-run --rm -it -- bash
```

Run the built `build/docker-run`, not `go run`: under `go run` every non-zero
exit status becomes 1.

### Images

Each run builds `go-luks2-integration-test:$(ITEST_ID)` and a matching
container name, so concurrent runs on one host do not collide. Each target
removes its own image and container on exit. Every image carries the label
`go-luks2-itest=1`. Nothing in the build or in CI runs `docker image prune`
or any other prune: on a shared daemon a prune deletes images other jobs still
need, so a job removes only what it created, by name. CI names its containers and compose projects under the prefix
`go-luks2-ci-`, and each job that starts containers first runs
`make ci-reap-stacks`, which removes only stopped or never-started stacks under that prefix,
and only once they are older than the runners' job timeout. The CI stages keep
their Go build, golangci-lint and module caches in named volumes under the same
prefix, never in a job container's own layer. There is one set for pushes to
`main` and scheduled runs, one for the merge queue and one for every other
event; the last two are filled from `main`'s set when empty or nearly so. On a
GitHub-hosted runner a host directory (`CI_GO_CACHE_DIR`) that `actions/cache`
restores takes the place of the volumes, and only runs on `main` save it.
`make ci-trim-caches` keeps the volumes' total on a host under
`CI_CACHE_MAX_GIB` (default 32 GiB) by removing the largest unused volume.

CI's integration image is named by its content instead: `make -s it-image`
prints `go-luks2-ci-it:` and 16 hex digits of a sha256 over the image's
inputs (`make -n it-image` lists them). A run
that finds that image already on the host skips the build, and holds it with a
created, never-started lease container while the job runs, so the image survives the
run and the next run of the same tree reuses it. `make ci-reap-stacks` removes
such an image once neither a lease nor any other container uses it and it was
neither built nor tagged within `REAP_IMAGE_MIN_AGE` seconds (default 7200).

To keep an image, name it: `ITEST_ID=debug make docker-build-integration`, and
remove it by name when done.
`ITEST_ID`, `ITEST_IMAGE` and `ITEST_CONTAINER` all take their values from the
environment when set.

## Observability

No logging. Every failure is a typed, returned `*errs.Error` (or one of the
few struct types above). There are no metric names or audit records to
document: this is a Layer 0 library with no process of its own (see
[api.md](api.md)).

## Key custody detail

This section mirrors [`internal/secret`](../../internal/secret/doc.go)'s
package documentation, which is the canonical copy — if the two disagree, that
file is right and this one is the defect. Design rationale and the trust
boundary are in [architecture.md](architecture.md#key-custody).

The ownership model: key material is owned by an `enclave.ByteAccess` handle
for its whole lifetime and only ever borrowed, through the narrowest
`WithBytes` window the consuming call permits. Nothing in this module returns
raw key bytes across a function boundary where an enclave handle could be
returned instead. `ByteAccess` is go-enclave's interface for a handle whose
bytes the process may read. Every handle that crosses the API, or that this
module creates, is go-enclave locked memory; the ones it creates come from
go-enclave's process allocator. A caller's handle that reports any other
backend is refused with `ErrNotLockedMemory`, its chain carrying a
`*NotLockedMemoryError` that names the reported backend, before it is read;
the refusal does not destroy it, because it stays the caller's. The check
reads the backend the handle reports. go-enclave has no unforgeable
provenance check, so a handle that misreports its backend is outside the
guarantee, like any caller that already holds the key. A
read-only copy is frozen through go-enclave's `Freezer` capability before it
is handed out; a handle without that capability fails the copy and is
destroyed. Deliberately not enclaved: encrypted keyslot material (already on
disk in that form), and KDF salts and the stored digest (cleartext header
fields).

Six residual exposures are documented, not five and not seven — `doc.go`'s own
preamble treats an undercount as worse than the current state:

1. **Credentials that arrive as plain bytes.** The library API takes
   `enclave.ByteAccess` (`Format`, `Unlock`, `UnlockKeyslot`, `AddKeyslot`,
   `ChangeKeyslot`, `ParseRecoveryKey`). What is left is the CLI's terminal
   prompt (`term.ReadPassword` returns a plain `[]byte`; `--key-file` is read
   straight into locked memory), `keyprovider.WithStdin` (non-secret helper
   input only) and the `[]byte` credential id `keyprovider.NewFIDO2Credential`
   returns (not secret).
2. **Validated-module KDF input — on two paths, the input is the master
   key.** `crypto/pbkdf2.Key` takes its password as a `string`, so
   `derivePBKDF2` must convert, for every enclave-held credential it borrows;
   inside the Go Cryptographic Module a second copy is made for the HMAC
   state. `x/crypto/argon2` copies its input into BLAKE2b state that is never
   wiped. This is a deliberate position, not an oversight: the project
   forbids hand-rolled cryptography, and a PBKDF2 or Argon2 rewritten to read
   its input from locked memory would be exactly that (for PBKDF2, one outside
   the Go Cryptographic Module) — see `doc.go` for the full reasoning.
3. **KDF output.** `crypto/pbkdf2.Key` and `argon2.IDKey` return their result
   on the ordinary heap; the derivation moves it into an enclave immediately,
   so the window is the return statement plus one copy.
4. **Expanded cipher keys.** `xts.NewCipher`/`crypto/aes` hold the AES key
   schedule on the ordinary heap for the cipher's lifetime; neither offers a
   way to place it elsewhere or wipe it. The keyslot wrap uses
   `golang.org/x/crypto/xts`, which is outside the Go Cryptographic Module.
5. **The kernel keyring.** The key spends the table load and resume in the
   kernel's session keyring, as a write-only `logon` key, then is
   revoked, unlinked and verified gone. Kernel keyrings are not namespaced by
   container (see [architecture.md](architecture.md#kernel-keyring)).
6. **Hash state.** `sha256.Sum256` leaves the area key (ESSIV salt) or the
   recovery credential (its printed digest) in the hash's internal state,
   which cannot be wiped.

A seventh exposure found anywhere in this codebase belongs in `doc.go`'s list
on the same commit that finds it, not here first.

**Core dumps.** go-enclave keeps an enclave's pages out of a core dump; the
plain heap copies in exposures 1–4 and 6 it cannot. That takes process
hardening, and go-enclave leaves it to the binary: importing go-enclave or any
package of this module changes no process state. `enclave.HardenProcess` sets
`RLIMIT_CORE` to 0/0 and, on Linux, `PR_SET_DUMPABLE` to 0. The rlimit alone
does not stop a `core_pattern` that pipes to a handler; the dumpable flag does.

- The `luks2` CLI calls it first thing in `internal/cli.Run`, before any
  command reads a credential, and exits non-zero with a `HardeningError` when
  it fails. There is no unhardened fallback.
- An application that embeds the library must call `enclave.HardenProcess`
  from its own `main`, before it handles a secret, to get the same protection.
  The `pkg/` packages never call it.
- Side effects of a non-dumpable process: its `/proc/<pid>` entries become
  root-owned and a same-uid process cannot ptrace-attach to it. The process's
  own `/proc/self` access is unaffected, and a program it execs (cryptsetup,
  a key-provider helper) is dumpable again.

## Offline reencryption data path

The rotation runs on an inactive device, or over the active mapping that
`ReencryptParams.Mapping` names (see **Open volumes** below). `pkg/luks2/reencrypt.go` rewrites a volume from an old volume key to a new
one in place, following cryptsetup's `lib/luks2/luks2_reencrypt.c`. It is cut
to key rotation: reencrypt mode, forward direction, checksum, journal or none
resilience, data under one of the ciphers `Format` writes, reencryption
metadata version 2. Anything else (encrypt or decrypt mode, backward,
datashift resilience, a data segment with dm-integrity, another data cipher,
version 1) is refused with `ErrUnsupported` before anything is written, at
start and at resume.

The data segment is sized before the init header is written: a fixed size
from the header, or for a dynamic segment the device size (`BLKGETSIZE64` on
a block device, through `internal/device.Size`) less the segment offset. A
device shorter than the segment offset, or a segment that ends past the
largest file offset, is refused with `ErrInvalidHeader` and leaves the volume
unchanged. Offsets and sizes stay `uint64` and become file offsets through
one bounds check that returns an error.

### Exported surface

```go
func (v *Volume) Reencrypt(ctx context.Context, key *Key, p ReencryptParams) (*Key, error)
func (v *Volume) ResumeReencrypt(ctx context.Context, pass enclave.ByteAccess, p ReencryptParams) (*Key, error)

type ReencryptParams struct {
	Cipher     string                  // "" keeps the segment's cipher
	KeySize    int                     // bits; 0 keeps the size, or the new cipher's first
	Resilience string                  // "" is journal; checksum; none
	Keyslots   []ReencryptKeyslot      // every keyslot of the old key
	Progress   func(ReencryptProgress) // after each hot zone; may be nil
	Mapping    string                  // the active mapping; "" is an inactive volume
}
type ReencryptKeyslot struct { Slot int; Pass enclave.ByteAccess }
type ReencryptProgress struct { Done, Total uint64 } // bytes of data
```

`Reencrypt` takes the unlocked old key and returns the new one; the caller
destroys both. `ResumeReencrypt` (cryptsetup `reencrypt --resume-only`)
takes one passphrase, opens the old and the new key with it from the
keyslots of the old and new digests, and runs to the end; only `Progress`
and `Mapping` may be set, since everything else is on the header. Both take the
volume's exclusive device lock for the whole run and, without a `Mapping`, an
exclusive claim of the device.

**Keyslot rebinding** (cryptsetup `src/utils_reencrypt.c`, `init_passphrase`
and `_add_new_keyslot`). The rotation replaces the key under every keyslot
of the old digest, so `Keyslots` must name each of them once, with the
credential that opens it. Before any write the call refuses an unnamed
keyslot of the old key, a slot named twice, a slot that does not exist or
belongs to another digest, and a credential that does not open its slot
(`ErrInvalidArgument`, `ErrWrongKey`). Each named slot gets a twin keyslot
for the new key, bound to no segment, with the same KDF type and priority:
argon2 keeps its time, memory and parallelism, pbkdf2 keeps its hash and
re-benchmarks the count, as cryptsetup does; a PBKDF2-SHA1 keyslot is refused
with `ErrInvalidArgument` (`ErrFIPSNotApproved` in FIPS mode). Every token that names an old
keyslot gains its twin. At the finish the old keyslots and the old digest go.

**Cipher change**. `Cipher` and `KeySize` choose among `Format`'s ciphers:
`aes-xts-plain64` with 256 or 512 bits and `aes-cbc-essiv:sha256` with 256.
Any other pair is `ErrUnsupported`. In FIPS mode only `aes-xts-plain64` is
accepted; a non-approved choice is refused with an error that matches both
`ErrFIPSNotApproved` and `ErrUnsupported`, never replaced. The sector size does
not change.

**Resilience** (cryptsetup `reencrypt_hotzone_protect_final`,
`reencrypt_recover_segment`, `reencrypt_length`):

| Mode | Stored before the data write | Recovery of a hot zone | Hot zone length |
|---|---|---|---|
| checksum | sha256 of each block of old ciphertext (a resume also accepts sha384 and sha512, as the header declares) | per block: old if the checksum matches, else new where the checksum proves it | area / hash size × block |
| journal (default) | the zone's old ciphertext itself | decrypt the journal with the old key, write under the new | the keyslot area size |
| none | nothing, and no hot zone header | none: a crash mid-zone loses that zone | 32 MiB |

Journal is the default. A fresh checksum run is refused with
`ErrUnsupported`: no write path this library uses guarantees that a block is
written untorn across a power cut, and a sector torn inside an encryption
sector matches no checksum, so the zone would be lost. A checksum run another
tool started is still resumed, unless it stopped inside a hot zone that was
written in part (below); a block is read as new only where its checksum
proves it. A fresh checksum run needs data of a whole number of checksum
blocks; a resumed one whose data ends inside a block moves to journal.

All three cap the zone at 1 GiB and align it as below. Under none a crash
before the data write is resumable from the last checkpoint. A crash between
the start of the data write and the post-zone header is not detected: a resume
reads the whole zone as old ciphertext and so destroys the part already
rewritten.

**Cancellation**. The context is checked between hot zones; `Progress` runs
on the caller's goroutine after each zone, so canceling from it stops the
run at the next checkpoint. `Progress` must not call a method of the same
`Volume`: the run holds the volume lock, and a method that takes it deadlocks.
A canceled run returns `ctx.Err()` (wrapped). Canceled before the init header,
it leaves the volume under the old key; after it, the header stays in
reencryption.

**After an interruption**. A volume left in reencryption does not unlock:
`Unlock` returns `ErrUnsupportedRequirement`. `ResumeReencrypt` or
`cryptsetup reencrypt --resume-only` continues the run, with the credential of
any keyslot that `Keyslots` named, since each opens both keys. When the header
records a hot zone, cryptsetup refuses to resume until `cryptsetup repair` has
recovered it; `ResumeReencrypt` recovers the zone itself, except a part-written
checksum zone (below). `Format` and
`Erase` do not refuse such a volume; they destroy it as they do any other. If
`ResumeReencrypt` reports that the volume is not in reencryption
(`ErrInvalidArgument`), the run either never started or was already finished:
`Unlock` opens the volume. An error while the freed keyslot areas are wiped is
of the second kind, since the final header is written before that wipe.

**Errors**. `ErrInvalidArgument`: a nil key or passphrase, no keyslots or an
incomplete list, an unknown resilience, `Reencrypt` on a volume already in
reencryption, `ResumeReencrypt` on one that is not, or with anything but
`Progress` and `Mapping` set; a `Mapping` that is not this volume's, or whose
table is not the one the rotation expects.
`ErrWrongKey`: a key that does not match the data segment's digest, a
credential that does not open its slot, or a resume passphrase that does not
open both keys. `ErrUnsupported`: datashift, backward, encrypt, decrypt, a data segment with integrity, a cipher or key size
`Format` does not write, a fresh checksum run, or a header with more than one
segment. `ErrFIPSNotApproved`: a cipher or keyslot KDF that FIPS mode refuses.
`ErrNoSpace`: no free keyslot, or no room in the header, for the new key's
keyslots. `ErrInvalidHeader`: a data segment the device cannot hold, or
recorded progress that does not fit it. `ErrDeviceInUse`: the volume is open
and no `Mapping` is set. The errors of a run with a `Mapping` are in
[api.md](api.md#rotating-an-open-volume).

**Open volumes**. Without `ReencryptParams.Mapping` only an inactive device is
rewritten: a mapped or mounted volume fails the exclusive claim with
`ErrDeviceInUse` before anything is read or written. With it, `Reencrypt` and
`ResumeReencrypt` rotate the volume over its active mapping while it stays
mounted. The field is the only way to ask for that. The driver is
`pkg/dmcrypt`'s, registered when the package is imported; a program without it
gets `ErrUnsupported`. The conditions of use are in
[api.md](api.md#rotating-an-open-volume).

The engine follows cryptsetup's dm reload of the hot zone: before each zone
the mapping is suspended, the zone is rewritten, and a table mapping the
finished prefix under the new key and the rest under the old is loaded and
resumed. A mapping that is already suspended, or carries a pending inactive
table, is refused on a fresh run; one suspended by another holder during the
run is refused with `ErrBusy` and left suspended. A failure or crash after a
zone's data write leaves the mapping suspended; a resume over the same mapping
validates the recorded progress first (an out-of-range or misaligned boundary
is `ErrInvalidHeader`), discards only a pending table the rotation itself
loaded, recovers the zone, and reloads and resumes the mapping. A refusal comes
before the first suspend and before either header copy or the data is written.
Before the init header and before the first suspend the run loads two
zero-filled keys into a private kernel keyring, so a keyring that refuses them
stops the run there. The mapping is opened, checked and pinned before the init
header, and stays pinned to the end of the run. The table of the finished
rotation, the whole segment under the new key, is loaded into the inactive slot
and cleared again before the init header, and again before a resume writes: a
cipher, sector size or key the kernel refuses changes nothing on the volume.
A table that does not load while no data was written since
the suspend is given up: the mapping runs again on the table it had.

Two gaps stay, because the kernel offers no atomic step for either. The
sole-holder check is a snapshot: a holder that opens the device after the check
is not excluded. The check of a pending table and its resume are two ioctls: a
privileged process that replaces the table in between has its table resumed,
which the run detects right after and answers by suspending the mapping again.

**Header copies**. A header copy left stale by a crash during reencryption
is repaired only by the runner, after the verification digest confirms the
reencryption state; any other opener leaves both copies as they are.

**Interop**. `test/integration/interop/reencrypt_test.go` runs on inactive
loop devices: this library resumes a run `cryptsetup reencrypt --init-only`
started, one cryptsetup was killed in (SIGKILL) and one whose recorded hot
zone still holds the old ciphertext; cryptsetup
`--resume-only` finishes a run of this library canceled part way under
journal and none resilience, and a fresh checksum run is refused with the
volume unchanged; and a finished rotation with a cipher change and two rebound
keyslots opens in cryptsetup under both passphrases.
`test/integration/dmcrypt/reencrypt_online_test.go` kills a rotation of a
mounted volume under write load, started by each tool, drops its mappings as a
power cut would, lets the other tool finish it on the inactive volume and
checks the files synced before through a fresh mapping by each tool.

### Data path

**Start** (`reencryptStart`, cryptsetup `reencrypt_init`). Under the device
lock, in cryptsetup's order:

1. A digest for the new key, bound to no segment (`LUKS2_digest_create`), and
   one new passphrase keyslot assigned to it for each keyslot being rebound
   (`crypt_keyslot_add_by_key` with `CRYPT_VOLUME_KEY_NO_SEGMENT`). Only the
   keyslot areas are written here; no header names them before step 4, and a
   failure before it wipes them again.
2. The reencrypt keyslot, the backup segments and the requirement flag
   (`header.ReencryptInit`).
3. The verification digest (`LUKS2_keyslot_reencrypt_digest_create`): a
   PBKDF2 digest over `reencrypt_assembly_verification_data`, which is
   `'v'`, `'0'+version`, both volume keys, the reencrypt keyslot
   (`reenc_keyslot_serialize`) and the backup segments
   (`backup_segments_serialize`). The buffer holds both keys, so it lives in
   locked memory.
4. Both header copies, naming all of the above in one header write, encoded
   with `EncodeMetadataIgnoringRequirements` and checked against the
   header-wide rules before the write.

**Run** (`reencryptRun`, cryptsetup `reencrypt_load` then `reencrypt_step`
per hot zone). The verification digest is checked against both keys first
(`LUKS2_reencrypt_digest_verify`); a wrong or swapped key is `ErrWrongKey`
and nothing is written. Then each hot zone goes through four writes, each
preceded by the device's write step hook:

| # | Write | cryptsetup |
|---|---|---|
| 1 | Hash of each checksum block of the zone's old ciphertext, into the reencrypt keyslot area, synced | `reencrypt_hotzone_protect_final`, `LUKS2_keyslot_reencrypt_store` |
| 2 | Hot header: the zone as its own segment | `reencrypt_context_update` + `LUKS2_hdr_write` before the data |
| 3 | The zone decrypted with the old key, encrypted with the new, synced | `crypt_storage_wrapper_decrypt`/`_encrypt`, `reencrypt_step` |
| 4 | Post-zone header: the zone joins the new segment | `reencrypt_context_update` + `LUKS2_hdr_write` after the data |

The table is for `checksum`. Under `journal`, write 1 stores the zone's old
ciphertext itself; under `none`, only writes 3 and 4 happen.

The context is checked between zones only; a zone, once begun, runs to its
post-zone header. A canceled run returns `ctx.Err()` with the header at the
last checkpoint.

**Hot zone sizing** (`reencrypt_length` for checksum): one hash per checksum
block must fit the reencrypt keyslot area, so a zone is
`area_size / hash_size * checksum sector size`, capped at 1 GiB
(`LUKS2_REENCRYPT_MAX_HOTZONE_LENGTH`) and at the run's maximum
(`max_hotzone_size`), aligned down to the largest of the old sector size, the
new sector size and the checksum block (`reencrypt_get_alignment`), and cut
to the data left. The IV of each sector is plain64 from the segment's
`iv_tweak`, counted in 512-byte units whatever the sector size: a LUKS2
segment never carries `iv_large_sectors`, so a 4096-byte sector advances the
IV by 8.

**Crash recovery** (`reencrypt_recover_segment`, checksum branch). Resume
needs nothing outside the header. A header in a hot zone means a crash after
write 2 and before write 4. Each checksum block of the zone is read back: if
it still hashes to the stored checksum it is old ciphertext and is decrypted
with the old key, otherwise it is already new and is decrypted with the new
key. The whole zone is then written under the new key and the post-zone
header follows. A crash before write 2 leaves the previous checkpoint, whose
zone is redone from the start; a crash after write 4 leaves the next one.
The tests crash before each of the four writes at the first, a middle and the
last zone, and once with a zone half old and half new. A checksum block
smaller than an encryption sector is never decrypted alone: an XTS sector is
one tweak, so the zone is resolved a sector at a time, and every block
checksum inside the sector must confirm it (old, new, or a mix torn at
sector boundaries).

**Resilience change on resume.** A checksum run imported from another tool
is resumed on a device that may not write an encryption sector atomically
(no write path here guarantees one; `atomicWriteUnit` reports 0). Before its
next zone write, at a checkpoint with no hot zone, such a run is moved to
journal resilience: the reencrypt keyslot is rewritten over the same area
(`header.ReencryptWithResilience`) and the verification digest recreated
over it, as cryptsetup does when a resume changes the resilience. A hot zone
found on resume is read against its checksums first. When it already holds
the new ciphertext throughout, nothing is written to it and the run goes on.
When every block still matches its old checksum, no write of it started: the
run commits the boundary before the zone, moves to journal there and does the
zone again. That first header write is made with an online mapping suspended,
which it stays if the write fails, because the header still names the zone's
checksums. When the zone holds old and new blocks, its write could tear an
encryption sector, which matches no checksum, and a journal cannot protect it:
the keyslot area holds the checksums, the only recovery data there is. So on a
device without a large enough atomic write unit that resume is
`ErrUnsupported` and both header copies and the data stay as they are;
`cryptsetup repair`, then `cryptsetup reencrypt --resume-only`, can finish such
a run. Where writes cannot tear, a second crash
during the recovery write is recovered like the first.

**Checkpoint size.** Start and resume encode the largest checkpoint the run
can still write (a hot zone between a done and an old part, past the data
already done) and refuse a run whose header JSON area cannot hold it, before
the init header or any suspension. Each number in it is counted at the
widest the run can reach, since a later checkpoint can have a digit more than
the largest-looking one. The hot-zone header is encoded before the
run marks the mapping touched, so an encode failure reloads the old table.
A completed fixed-length segment shorter than the data is `ErrInvalidHeader`.
Recorded progress is validated before a stale header copy is repaired.

**Pending tables.** A recovery discards a pending table only on a mapping
the run left suspended, when every target carries exactly the run's keyring
key reference (`:<size>:logon:<description>`: the key's size in bytes, the
key type, and the mapping UUID plus `-new` or `-old`) and the table splits at
the boundary the header records. It does so at the first suspend, after every
other check. The kernel replaces a pending table without notice and resumes
whichever is pending, so each reload checks around both calls: a table that
is pending before the load is refused, the pending table is read again right
before the resume, and the live table right after it. A table another manager
loaded, a cleared slot or a renamed mapping is `ErrBusy`/`ErrDeviceChanged`,
and the mapping stays, or is again, suspended. No kernel lock spans the calls:
another manager's table loaded between the check and the load is lost, and one
loaded between the last read and the resume is live until the check after it.

**Finish** (`reencrypt_teardown_ok`). The final header holds the single new
segment, the new digest bound to it, and no backup segments, reencrypt
keyslot, verification digest, old digest, old keyslots or requirement. It
goes through the normal header write. The freed keyslot areas are wiped
after that write, so a crash between the two leaves a correct header with
stale bytes in unused areas, never a header that names wiped areas.
