// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/pkg/filesystem"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

// create formats a new LUKS2 volume on a block device in place, or on a new sparse file that is attached, unlocked and given a filesystem.

// createUsage is also printed directly to stdout by runCreate when <path>
// is missing, matching the pre-rewrite CLI (docs/volumes/cli.md#create).
const createUsage = "Usage: luks2 create [options] <path> [size] [filesystem]\n\n" +
	"A block device is formatted in place; size and filesystem are ignored.\n" +
	"A path that does not exist yet is a new file volume and needs <size>\n" +
	"(a number with an optional K, M, G or T suffix). filesystem is ext4\n" +
	"(default), xfs or vfat.\n\n" +
	"Options:\n" + keyFileHelp + kdfFlagsHelp + keyslotCipherFlagsHelp +
	"  --batch-mode, --yes  Do not ask for confirmation\n" +
	"  --force              Format a block device that already holds a LUKS header or a filesystem\n" +
	"  --integrity <type>   Authenticate every sector over dm-integrity with AES-XTS:\n" +
	"                       hmac-sha256 or hmac-sha512 (or hmac(sha256), hmac(sha512)).\n" +
	"                       Block devices only. The data area is written in full\n" +
	"                       once, so formatting takes as long as a wipe.\n"

// integrityTypeName maps cryptsetup's CLI spelling of an integrity type
// ("hmac-sha256") onto the header's ("hmac(sha256)"); any other value,
// header spelling included, passes through for FormatParams to judge.
func integrityTypeName(s string) string {
	if alg, ok := strings.CutPrefix(s, "hmac-"); ok && alg != "" {
		return "hmac(" + alg + ")"
	}
	return s
}

func createCommand() *command {
	return &command{
		name:     "create",
		synopsis: "Create a new LUKS2 volume",
		usage:    createUsage,
		run:      runCreate,
	}
}

func runCreate(ctx context.Context, e *env, args []string) error {
	f := newFlags("create")
	key := keyFileFlag(f, "key-file")
	kdfFlags := declareKDFFlags(f)
	slotFlags := declareKeyslotCipherFlags(f)
	batch := batchFlags(f)
	force := f.Bool("force")
	integrityFlag := f.String("integrity", "")
	positional, err := f.parse(args)
	if err != nil {
		return err
	}
	integrityType := integrityTypeName(*integrityFlag)
	if len(positional) < 1 {
		_, _ = fmt.Fprint(e.stdout, createUsage)
		return &UsageError{Command: "create", Detail: "want <path> [size] [filesystem]"}
	}

	// Settled before anything is created, claimed or asked: a KDF this
	// mode refuses must stop the command before any of that happens.
	kdf, kdfLabel, err := kdfFlags.resolve()
	if err != nil {
		reportKDFRefusal(e, err)
		return err
	}
	slotCipher, slotKeySize, err := slotFlags.resolve()
	if err != nil {
		return err
	}
	params := luks2.FormatParams{KDF: kdf, Integrity: integrityType, KeyslotCipher: slotCipher, KeyslotKeySize: slotKeySize}

	path, err := absPath("create", positional[0])
	if err != nil {
		return err
	}

	// What is at the path decides the flow, not its spelling: a /dev name
	// that is not a block device is refused rather than created as a file.
	kind, err := createPathKind(path)
	if err != nil {
		return err
	}
	switch {
	case kind == pathBlockDevice:
		return createBlockDevice(ctx, e, path, *key, params, kdfLabel, batch(), *force)
	case kind == pathAbsent && !looksLikeADeviceName(path) && integrityType != "":
		// The data-area pass maps the device through dm-integrity, which
		// needs a block device; refused before the file is created.
		return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: "--integrity needs a block device; attach the file to a loop device first"}
	case kind == pathAbsent && !looksLikeADeviceName(path):
		return createFile(ctx, e, path, positional[1:], *key, params, kdfLabel)
	case kind == pathAbsent:
		return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: fmt.Sprintf("no such block device: %s", path)}
	default:
		return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: fmt.Sprintf("file already exists: %s (remove it first if you want to recreate it)", path)}
	}
}

func createBlockDevice(ctx context.Context, e *env, device string, key keySource, params luks2.FormatParams, kdfLabel string, batch, force bool) error {
	_, _ = fmt.Fprintf(e.stdout, "Creating a LUKS2 volume on %s\n", device)

	// Probed before anything is asked: a device that is in use is refused
	// whatever the flags say, and one that holds data is refused without
	// --force.
	found, release, err := claimDevice(device)
	if err != nil {
		return err
	}
	claimed := true
	unclaim := func() {
		if claimed {
			release()
			claimed = false
		}
	}
	defer unclaim()

	if found != "" {
		if !force {
			return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: fmt.Sprintf("%s holds %s; pass --force to destroy it", device, found)}
		}
		_, _ = fmt.Fprintf(e.stdout, "WARNING: %s holds %s, which formatting destroys.\n", device, found)
	}

	// Whole-stdin key input and a confirmation cannot share one stream.
	if key.path == stdinKeyFile && !batch {
		return &UsageError{Command: "create", Detail: "--key-file - reads standard input, so the confirmation cannot; pass --batch-mode"}
	}
	_, _ = fmt.Fprintf(e.stdout, "WARNING: this will overwrite data on %s irrevocably.\n", device)
	if err := confirmDestructive(e, "Type 'YES' to confirm: ", batch); err != nil {
		return refuseUnconfirmed(e, "Create", err)
	}

	pass, err := readPassphrase(e, "Enter passphrase for new volume: ", true, key)
	if err != nil {
		return err
	}
	defer e.custody.Release(pass)
	label, err := promptLabel(e, key)
	if err != nil {
		return err
	}

	// The exclusive claim is held through the confirmation and the
	// passphrase prompt, and given up just before Format, which opens the
	// device again itself.
	unclaim()

	v, err := luks2.Open(ctx, device)
	if err != nil {
		return err
	}
	defer func() { _ = v.Close() }()

	params.Label = label
	if err := v.Format(ctx, pass, params); err != nil {
		return err
	}

	_, _ = fmt.Fprintln(e.stdout, "LUKS2 volume created successfully.")
	_, _ = fmt.Fprintf(e.stdout, "  KDF: %s\n", kdfLabel)
	_, _ = fmt.Fprintln(e.stdout, "\nNext steps:")
	_, _ = fmt.Fprintf(e.stdout, "  1. Open:  sudo luks2 open %s myvolume\n", device)
	_, _ = fmt.Fprintln(e.stdout, "  2. Mount: sudo luks2 mount myvolume /mnt/encrypted")
	return nil
}

func createFile(ctx context.Context, e *env, path string, rest []string, key keySource, params luks2.FormatParams, kdfLabel string) error {
	if len(rest) < 1 {
		_, _ = fmt.Fprintln(e.stdout, "Error: Size required for file volumes")
		_, _ = fmt.Fprintln(e.stdout, "Usage: luks2 create <path> <size> [filesystem]")
		return &UsageError{Command: "create", Detail: "file volumes need <size>; want <path> <size> [filesystem]"}
	}
	size, err := parseSize("create", rest[0])
	if err != nil {
		return err
	}
	fstype := "ext4"
	if len(rest) > 1 {
		fstype = rest[1]
	}
	if !isCreateFilesystem(fstype) {
		return &UsageError{Command: "create", Detail: fmt.Sprintf("unsupported filesystem %q (want ext4, xfs or vfat)", fstype)}
	}

	_, _ = fmt.Fprintf(e.stdout, "Creating a LUKS2 encrypted file: %s (%s)\n", path, rest[0])

	// Created exclusively: a planted symlink is refused, only the owner can read it, and cleanup removes only this run's file.
	fh, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600) // #nosec G304 -- the operator's own <path> argument
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return &errs.Error{Kind: errs.ErrInvalidArgument, Detail: fmt.Sprintf("file already exists: %s (remove it first if you want to recreate it)", path)}
		}
		return err
	}
	defer func() { _ = fh.Close() }()
	cleanup := func() { _ = removeCreatedFile(path, fh) }

	if err := fh.Truncate(size); err != nil {
		cleanup()
		return err
	}

	pass, err := readPassphrase(e, "Enter passphrase for new volume: ", true, key)
	if err != nil {
		cleanup()
		return err
	}
	defer e.custody.Release(pass)
	label, err := promptLabel(e, key)
	if err != nil {
		cleanup()
		return err
	}

	v, err := luks2.Open(ctx, path)
	if err != nil {
		cleanup()
		return err
	}
	params.Label = label
	if err := v.Format(ctx, pass, params); err != nil {
		_ = v.Close()
		cleanup()
		return err
	}
	_ = v.Close()

	_, _ = fmt.Fprintln(e.stdout, "LUKS2 volume created successfully.")
	_, _ = fmt.Fprintf(e.stdout, "  KDF: %s\n", kdfLabel)

	const volumeName = "luks-auto"
	steps := remainingSteps{path: path, key: key, name: volumeName, fstype: filesystem.Type(fstype), label: label}
	loopDev, err := e.host.looper.attach(ctx, path)
	if err != nil {
		_, _ = fmt.Fprintf(e.stderr, "Failed to set up a loop device for %s: %v\n", path, err)
		_, _ = fmt.Fprintf(e.stderr, "The container at %s was formatted but is not open.\n", path)
		steps.report(e.stderr)
		return err
	}
	giveUp := func(cause error) error {
		err := detachAndReport(ctx, e, loopDev, path, cause)
		steps.report(e.stderr)
		return err
	}

	v2, err := luks2.Open(ctx, loopDev.path())
	if err != nil {
		return giveUp(err)
	}
	volumeKey, err := v2.Unlock(ctx, pass)
	if err != nil {
		_ = v2.Close()
		return giveUp(err)
	}
	m, err := e.host.activator.activate(ctx, v2, volumeKey, volumeName)
	volumeKey.Destroy()
	_ = v2.Close()
	if err != nil {
		return giveUp(err)
	}

	_, _ = fmt.Fprintf(e.stdout, "Volume unlocked as: %s\n", m.path())

	if err := e.host.mounter.make(ctx, m.path(), filesystem.Type(fstype), filesystem.MakeParams{Label: label}); err != nil {
		_, _ = fmt.Fprintf(e.stderr, "Failed to create the %s filesystem: %v\n", fstype, err)
		cctx, stop := cleanupContext(ctx)
		defer stop()
		if derr := e.host.activator.deactivate(cctx, volumeName); derr != nil {
			_, _ = fmt.Fprintf(e.stderr, "Failed to close %s: %v; run: luks2 close %s\n", volumeName, derr, volumeName)
		} else if _, derr := e.host.looper.detach(cctx, loopDev); derr != nil {
			_, _ = fmt.Fprintf(e.stderr, "Failed to detach %s: %v; run: losetup -d %s\n", loopDev.path(), derr, loopDev.path())
		}
		return err
	}

	_, _ = fmt.Fprintf(e.stdout, "Created a %s filesystem.\n", fstype)
	_, _ = fmt.Fprintln(e.stdout, "\nReady to use:")
	_, _ = fmt.Fprintf(e.stdout, "  sudo luks2 mount %s /mnt/encrypted\n", volumeName)
	_, _ = fmt.Fprintln(e.stdout, "Cleanup:")
	_, _ = fmt.Fprintln(e.stdout, "  sudo luks2 unmount /mnt/encrypted")
	_, _ = fmt.Fprintf(e.stdout, "  sudo luks2 close %s\n", volumeName)
	return nil
}

// cleanupTimeout bounds the teardown create runs after a failure.
const cleanupTimeout = 30 * time.Second

// cleanupContext returns the context create's teardown runs under: ctx's
// values without its cancellation, so an interrupt does not leave the mapping
// and loop device behind, bounded so a stuck device cannot hang the command.
func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

// detachAndReport reports the failed unlock or activation, detaches create's loop device, and leaves the container for the operator.
func detachAndReport(ctx context.Context, e *env, d loopDevice, path string, cause error) error {
	_, _ = fmt.Fprintf(e.stderr, "Failed to open %s: %v\n", d.path(), cause)
	cctx, stop := cleanupContext(ctx)
	defer stop()
	if _, err := e.host.looper.detach(cctx, d); err != nil {
		_, _ = fmt.Fprintf(e.stderr, "Failed to detach loop device %s: %v\n", d.path(), err)
		_, _ = fmt.Fprintf(e.stderr, "Detach it with: losetup -d %s\n", d.path())
	} else {
		_, _ = fmt.Fprintf(e.stderr, "Detached loop device %s.\n", d.path())
	}
	_, _ = fmt.Fprintf(e.stderr, "The container at %s was formatted but is not open.\n", path)
	return cause
}

// remainingSteps is what create still had to do to a formatted container
// when it stopped: attach it, open it and make its filesystem.
type remainingSteps struct {
	path   string
	key    keySource
	name   string
	fstype filesystem.Type
	label  string
}

// report writes the steps as shell commands that give the result create
// would have given. mkfs runs only after a successful open: when the name is
// already in use, /dev/mapper/<name> is another volume.
func (r remainingSteps) report(w io.Writer) {
	open := "luks2 open "
	if r.key.path != "" {
		open += "--key-file " + shellQuote(r.key.path) + " "
	}
	_, _ = fmt.Fprintln(w, "It has no filesystem yet. To finish by hand, run as root in one shell:")
	_, _ = fmt.Fprintln(w, "  1. Attach a loop device:")
	_, _ = fmt.Fprintf(w, "       dev=$(losetup -f --show %s)\n", shellQuote(r.path))
	_, _ = fmt.Fprintf(w, "  2. Open the volume, then make the %s filesystem:\n", r.fstype)
	_, _ = fmt.Fprintf(w, "       %s\"$dev\" %s &&\n", open, r.name)
	_, _ = fmt.Fprintf(w, "       %s /dev/mapper/%s\n", r.mkfs(), r.name)
	_, _ = fmt.Fprintf(w, "If the name %s is already in use, put another name in both commands of step 2.\n", r.name)
}

// mkfs returns the command filesystem.Make runs for the filesystem and
// label, up to the device.
func (r remainingSteps) mkfs() string {
	cmd, labelFlag := "mkfs."+string(r.fstype), " -L "
	if r.fstype == filesystem.FAT32 {
		cmd, labelFlag = "mkfs.fat -F 32", " -n "
	}
	if r.label != "" {
		cmd += labelFlag + shellQuote(r.label)
	}
	return cmd + " --"
}

// shellQuote quotes s as one word of a POSIX shell command.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// promptLabel asks for an optional volume label, only when the credential
// came from a terminal: there is nobody to answer it otherwise, and
// reading a line would consume whatever a script piped next. The label is
// the whole line less surrounding white space; end of input is no label.
func promptLabel(e *env, key keySource) (string, error) {
	if key.path != "" || !stdinIsTerminal(e) {
		return "", nil
	}
	_, _ = fmt.Fprint(e.stdout, "Enter volume label (optional, press Enter to skip): ")
	line, err := readConfirmation(e.stdin)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", &errs.Error{Kind: errs.ErrIO, Detail: "failed to read the volume label", Err: err}
	}
	return strings.TrimSpace(line), nil
}

// isCreateFilesystem reports whether create will build name's filesystem.
// zfs is excluded: it needs a pool name create has no option for.
func isCreateFilesystem(name string) bool {
	switch filesystem.Type(name) {
	case filesystem.Ext4, filesystem.XFS, filesystem.FAT32:
		return true
	}
	return false
}

// looksLikeADeviceName reports whether path names something under /dev
// other than /dev/shm, so an absent path there is refused as "no such
// block device" rather than created as a file.
func looksLikeADeviceName(path string) bool {
	return strings.HasPrefix(path, "/dev/") && path != "/dev/shm" && !strings.HasPrefix(path, "/dev/shm/")
}
