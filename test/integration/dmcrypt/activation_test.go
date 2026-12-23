// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package dmcrypt_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/anatol/devmapper.go"
	"github.com/jeremyhahn/go-enclave"
	"golang.org/x/sys/unix"

	dm "github.com/jeremyhahn/go-luks2/internal/dm"
	"github.com/jeremyhahn/go-luks2/internal/keyring"
	"github.com/jeremyhahn/go-luks2/pkg/dmcrypt"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/jeremyhahn/go-luks2/test/internal/harness"
)

// Activation safety against the real kernel and cryptsetup: rollback, keyring release, readiness, busy handling and mapping-name scope.

func activationImage(t *testing.T, name string, sizeMiB int, fill []byte) string {
	t.Helper()

	image := filepath.Join(t.TempDir(), name)
	f, err := os.Create(image) // #nosec G304 -- under t.TempDir()
	if err != nil {
		t.Fatalf("creating %s failed: %v", image, err)
	}
	if err := f.Truncate(int64(sizeMiB) << 20); err != nil {
		t.Fatalf("sizing %s failed: %v", image, err)
	}
	if fill != nil {
		if _, err := f.WriteAt(fill, 0); err != nil {
			t.Fatalf("filling %s failed: %v", image, err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatalf("closing %s failed: %v", image, err)
	}
	return image
}

func attachLoop(t *testing.T, image string) string {
	t.Helper()
	loopDev, err := harness.SetupLoopDevice(image)
	if err != nil {
		t.Fatalf("attaching %s failed: %v", image, err)
	}
	t.Cleanup(func() {
		if err := harness.DetachLoopDevice(loopDev); err != nil {
			t.Errorf("detaching %s failed: %v", loopDev, err)
		}
	})
	return loopDev
}

func activationLoop(t *testing.T, name string, sizeMiB int, fill []byte) (loopDev, image string) {
	t.Helper()
	image = activationImage(t, name, sizeMiB, fill)
	return attachLoop(t, image), image
}

func libraryVolumeLoop(t *testing.T, name string) string {
	t.Helper()
	image := activationImage(t, name, 64, nil)
	formatWithLibraryCheap(t, image)
	return attachLoop(t, image)
}

func deviceDigest(t *testing.T, device string, n int64) [32]byte {
	t.Helper()
	f, err := os.Open(device) // #nosec G304 -- a loop device this test attached
	if err != nil {
		t.Fatalf("opening %s failed: %v", device, err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.CopyN(h, f, n); err != nil {
		t.Fatalf("reading %s failed: %v", device, err)
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// openAndUnlock opens device and derives its master key with passphrase.
func openAndUnlock(t *testing.T, device string, passphrase []byte) (*luks2.Volume, *luks2.Key) {
	t.Helper()

	v, err := luks2.Open(context.Background(), device)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	t.Cleanup(func() { _ = v.Close() })

	pass, err := enclave.NewMemoryCopy(passphrase)
	if err != nil {
		t.Fatalf("could not hold the passphrase in protected memory: %v", err)
	}
	defer func() { _ = pass.Destroy() }()

	key, err := v.Unlock(context.Background(), pass)
	if err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	t.Cleanup(key.Destroy)

	return v, key
}

// activateRecorded is dmcrypt.Activate with the mapping recorded in the run
// ledger before it is created, so a run that dies at any point
// after still leaves an entry a later run's reaper can remove. A record failure
// refuses the activation; a mapping live under an identity other than the
// recorded one is deactivated rather than left unattributable.
func activateRecorded(v *luks2.Volume, key *luks2.Key, name string) error {
	_, err := activateRecordedMapping(v, key, name)
	return err
}

// activateRecordedMapping is activateRecorded that also returns the Mapping
// Activate reported.
func activateRecordedMapping(v *luks2.Volume, key *luks2.Key, name string) (*dmcrypt.Mapping, error) {
	ctx := context.Background()
	var mapping *dmcrypt.Mapping
	err := runSuite.Ledger.ActivateRecordedAhead(runSuite.Remover, v.Path(), name, func() error {
		var err error
		mapping, err = dmcrypt.Activate(ctx, v, key, name)
		return err
	})
	if err != nil && mapping != nil {
		_ = dmcrypt.Deactivate(ctx, name)
	}
	return mapping, err
}

// mappedPath resolves name's mapping to its device-mapper path through pkg/dmcrypt.Lookup.
func mappedPath(t *testing.T, name string) (string, error) {
	t.Helper()
	m, err := dmcrypt.Lookup(context.Background(), name)
	if err != nil {
		return "", err
	}
	return m.Path(), nil
}

func isActive(name string) bool {
	_, err := dmcrypt.Lookup(context.Background(), name)
	return err == nil
}

func TestMappingNameTraversalIsRefusedOnTheRealKernel(t *testing.T) {
	requireRoot(t)

	pattern := bytes.Repeat([]byte("raw-disk-must-survive "), 1<<14)
	loopDev, _ := activationLoop(t, "traversal-victim.img", 16, pattern)
	before := deviceDigest(t, loopDev, 16<<20)

	name := "../" + filepath.Base(loopDev)
	if fi, err := os.Stat(filepath.Join("/dev/mapper", name)); err != nil || fi.Mode()&os.ModeDevice == 0 {
		t.Fatalf("fixture: /dev/mapper/%s does not reach the raw device (%v), so this test proves nothing", name, err)
	}

	if isActive(name) {
		t.Errorf("Lookup(%q) reports a live mapping", name)
	}
	if path, err := mappedPath(t, name); !errors.Is(err, dmcrypt.ErrInvalidName) {
		t.Errorf("Lookup(%q) = %q, %v; want ErrInvalidName", name, path, err)
	}
	if err := harness.MakeFilesystem(name, "ext4", "pwned"); !errors.Is(err, dmcrypt.ErrInvalidName) {
		t.Errorf("MakeFilesystem(%q) = %v; want ErrInvalidName", name, err)
	}
	mountPoint := t.TempDir()
	if err := harness.Mount(harness.MountOptions{Device: name, MountPoint: mountPoint, FSType: "ext4"}); !errors.Is(err, dmcrypt.ErrInvalidName) {
		_ = harness.Unmount(mountPoint, 0)
		t.Errorf("Mount(%q) = %v; want ErrInvalidName", name, err)
	}
	if _, err := harness.IsMappingMounted(name); !errors.Is(err, dmcrypt.ErrInvalidName) {
		t.Errorf("IsMappingMounted(%q) = %v; want ErrInvalidName", name, err)
	}
	if _, err := dmcrypt.Activate(context.Background(), nil, nil, name); !errors.Is(err, dmcrypt.ErrInvalidName) {
		t.Errorf("Activate(%q) = %v; want ErrInvalidName", name, err)
	}

	if deviceDigest(t, loopDev, 16<<20) != before {
		t.Fatal("the raw device behind /dev/mapper/" + name + " was modified")
	}
}

func writeThroughMapping(t *testing.T, name string, data []byte) {
	t.Helper()
	path, err := mappedPath(t, name)
	if err != nil {
		t.Fatalf("Lookup failed: %v", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0) // #nosec G304 -- the mapping this test opened
	if err != nil {
		t.Fatalf("opening %s failed: %v", path, err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteAt(data, 0); err != nil {
		t.Fatalf("writing through %s failed: %v", path, err)
	}
	if err := f.Sync(); err != nil {
		t.Fatalf("syncing %s failed: %v", path, err)
	}
}

func readThroughMapping(t *testing.T, name string, n int) []byte {
	t.Helper()
	path, err := mappedPath(t, name)
	if err != nil {
		t.Fatalf("Lookup failed: %v", err)
	}
	f, err := os.Open(path) // #nosec G304 -- the mapping this test opened
	if err != nil {
		t.Fatalf("opening %s failed: %v", path, err)
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, 0); err != nil {
		t.Fatalf("reading through %s failed: %v", path, err)
	}
	return buf
}

// TestConcurrentActivatesLeaveTheWinnersMappingIntact is
// TestConcurrentUnlocksLeaveTheWinnersMappingIntact (now Activate's own
// race, since activation -- not key derivation -- is what device-mapper's
// create ioctl makes exclusive).
func TestConcurrentActivatesLeaveTheWinnersMappingIntact(t *testing.T) {
	requireRoot(t)

	loopDev := libraryVolumeLoop(t, "race.img")
	v, key := openAndUnlock(t, loopDev, []byte(canonicalPassphrase))

	name := runVolume(t, "race")
	defer releaseVolume(t, name)

	marker := []byte("written-through-the-winners-mapping")
	if err := activateRecorded(v, key, name); err != nil {
		t.Fatalf("the setup activation failed: %v", err)
	}
	writeThroughMapping(t, name, marker)
	if err := dmcrypt.Deactivate(context.Background(), name); err != nil {
		t.Fatal(err)
	}

	const rounds = 15
	for round := range rounds {
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make([]error, 2)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs[i] = activateRecorded(v, key, name)
			}()
		}
		close(start)
		wg.Wait()

		winners := 0
		for _, err := range errs {
			switch {
			case err == nil:
				winners++
			case errors.Is(err, dmcrypt.ErrActive), errors.Is(err, dmcrypt.ErrKeyringEntryExists):
			default:
				t.Fatalf("round %d: a loser failed with an untyped or wrong error: %v", round, err)
			}
			if errors.Is(err, dmcrypt.ErrStillLive) {
				t.Fatalf("round %d: a loser claims a mapping of its own: %v", round, err)
			}
		}
		if winners != 1 {
			t.Fatalf("round %d: %d activations succeeded, want exactly 1 (errors %v)", round, winners, errs)
		}
		if !isActive(name) {
			t.Fatalf("round %d: the winner's mapping is gone after the loser returned", round)
		}
		if got := readThroughMapping(t, name, len(marker)); !bytes.Equal(got, marker) {
			t.Fatalf("round %d: the surviving mapping does not decrypt the volume: read %q", round, got)
		}
		if err := dmcrypt.Deactivate(context.Background(), name); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
}

func TestActivateUnderTheLongestValidNameOnTheRealKernel(t *testing.T) {
	overhead := len(runVolume(t, "x")) - 1
	name := runVolume(t, strings.Repeat("l", dmcrypt.MaxNameLength-overhead))
	if len(name) != dmcrypt.MaxNameLength {
		t.Fatalf("fixture: the name is %d bytes, want %d", len(name), dmcrypt.MaxNameLength)
	}
	loopDev := libraryVolumeLoop(t, "long-name.img")
	v, key := openAndUnlock(t, loopDev, []byte(canonicalPassphrase))

	defer releaseVolume(t, name)
	if err := activateRecorded(v, key, name); err != nil {
		t.Fatalf("Activate under a valid %d-byte name failed: %v", len(name), err)
	}
	info, err := devmapper.InfoByName(name)
	if err != nil {
		t.Fatalf("dm lookup failed: %v", err)
	}
	const dmUUIDMaxLength = 128
	if len(info.UUID) != dmUUIDMaxLength {
		t.Fatalf("the kernel holds a %d-byte UUID %q, want %d", len(info.UUID), info.UUID, dmUUIDMaxLength)
	}
	if err := dmcrypt.Deactivate(context.Background(), name); err != nil {
		t.Fatalf("Deactivate failed: %v", err)
	}
	if isActive(name) {
		t.Fatal("the mapping is still there after Deactivate")
	}
}


// TestActivateDeactivateLookupRoundTrip is the end-to-end happy path: a
// real dm-crypt target is created, named, found by Lookup, read from and
// written to through its mapped path, and torn down again.
func TestActivateDeactivateLookupRoundTrip(t *testing.T) {
	name := runVolume(t, "roundtrip")
	loopDev := libraryVolumeLoop(t, "roundtrip.img")
	v, key := openAndUnlock(t, loopDev, []byte(canonicalPassphrase))

	defer releaseVolume(t, name)
	mapping, err := activateRecordedMapping(v, key, name)
	if err != nil {
		t.Fatalf("Activate failed: %v", err)
	}
	if mapping.Name != name {
		t.Fatalf("mapping.Name = %q, want %q", mapping.Name, name)
	}
	if mapping.Path() != "/dev/mapper/"+name {
		t.Fatalf("mapping.Path() = %q", mapping.Path())
	}

	looked, err := dmcrypt.Lookup(context.Background(), name)
	if err != nil {
		t.Fatalf("Lookup failed right after Activate: %v", err)
	}
	if looked.UUID != mapping.UUID || looked.Major != mapping.Major || looked.Minor != mapping.Minor {
		t.Fatalf("Lookup = %+v, want the identity Activate reported: %+v", looked, mapping)
	}

	// A write through the mapping and a read-back agree only if the kernel
	// resolved the keyring reference and decrypts with the right key.
	written := bytes.Repeat([]byte{0xA5}, 4096)
	writeThroughMapping(t, name, written)
	if !bytes.Equal(readThroughMapping(t, name, len(written)), written) {
		t.Fatal("the mapped device did not read back what was written to it")
	}

	if err := dmcrypt.Deactivate(context.Background(), name); err != nil {
		t.Fatalf("Deactivate failed: %v", err)
	}
	if _, err := dmcrypt.Lookup(context.Background(), name); !errors.Is(err, dmcrypt.ErrNotActive) {
		t.Fatalf("Lookup after Deactivate = %v, want ErrNotActive", err)
	}
}

// TestActivateRefusesAnAlreadyActiveNameOnTheRealKernel confirms the
// early refusal reaches the real device-mapper control node.
func TestActivateRefusesAnAlreadyActiveNameOnTheRealKernel(t *testing.T) {
	name := runVolume(t, "already-active")
	loopDev := libraryVolumeLoop(t, "already-active.img")
	v, key := openAndUnlock(t, loopDev, []byte(canonicalPassphrase))

	defer releaseVolume(t, name)
	if err := activateRecorded(v, key, name); err != nil {
		t.Fatalf("the first Activate failed: %v", err)
	}
	if err := activateRecorded(v, key, name); !errors.Is(err, dmcrypt.ErrActive) {
		t.Fatalf("a second Activate under the same name = %v, want ErrActive", err)
	}
	if !isActive(name) {
		t.Fatal("the refused second Activate took down the first mapping")
	}
}

// TestDeactivateReportsErrNotActiveOnTheRealKernel is Lookup's refusal
// sibling, against the real control node.
func TestDeactivateReportsErrNotActiveOnTheRealKernel(t *testing.T) {
	name := runVolume(t, "never-activated")
	if err := dmcrypt.Deactivate(context.Background(), name); !errors.Is(err, dmcrypt.ErrNotActive) {
		t.Fatalf("Deactivate of a name nothing opened = %v, want ErrNotActive", err)
	}
}


// mappingUUIDFor is the dm UUID activating device under name gives the
// mapping, derived from the header as the write-ahead ledger derives it.
func mappingUUIDFor(t *testing.T, device, name string) string {
	t.Helper()
	hdr, _, err := harness.ReadHeader(device)
	if err != nil {
		t.Fatalf("reading the header of %s failed: %v", device, err)
	}
	return harness.MappingUUID(strings.TrimRight(string(hdr.UUID[:]), "\x00"), name)
}

// sessionRing pins the calling goroutine to its thread and returns the
// thread's session keyring; the pin is released when the test ends.
func sessionRing(t *testing.T) (keyring.Syscalls, int) {
	t.Helper()
	t.Cleanup(keyring.PinOSThread())
	live := keyring.Live()
	ring, err := live.SessionRing()
	if err != nil {
		t.Fatalf("resolving the session keyring failed: %v", err)
	}
	return live, ring
}

// TestTheActiveTableNamesTheKeyByItsLogonReference proves the live crypt
// table carries the volume key as a logon keyring reference, not as key
// bytes. The table line is never printed: on a failure it may hold the key.
func TestTheActiveTableNamesTheKeyByItsLogonReference(t *testing.T) {
	name := runVolume(t, "table-key")
	loopDev := libraryVolumeLoop(t, "table-key.img")
	v, key := openAndUnlock(t, loopDev, []byte(canonicalPassphrase))
	uuid := mappingUUIDFor(t, loopDev, name)

	defer releaseVolume(t, name)
	mapping, err := activateRecordedMapping(v, key, name)
	if err != nil {
		t.Fatalf("Activate failed: %v", err)
	}
	if mapping.UUID != uuid {
		t.Fatalf("Activate reported UUID %q, want %q", mapping.UUID, uuid)
	}

	out, err := exec.Command("dmsetup", "table", "--showkeys", name).Output() // #nosec G204 -- the run-scoped name this test activated
	defer clear(out)
	if err != nil {
		t.Fatalf("dmsetup table --showkeys failed: %v", err)
	}
	fields := strings.Fields(string(out))
	if len(fields) < 5 || fields[2] != "crypt" {
		t.Fatalf("the table is not a single crypt target (%d fields; the line is not printed)", len(fields))
	}
	// formatWithLibraryCheap uses a 512-bit key: 64 bytes.
	want := ":64:" + keyring.KeyType + ":" + keyring.Description(uuid)
	if fields[4] != want {
		t.Fatalf("the table's key field is not %q (it is %d bytes; the line is not printed because it may hold the key)",
			want, len(fields[4]))
	}
}

// TestActivateLeavesNoEntryInTheSessionKeyring proves the volume key's
// keyring entry is gone once Activate returns. Its control plants an entry
// under the mapping's description first: Activate refusing it proves this
// thread and Activate's thread search the same ring, so the absence checked
// afterwards means something.
func TestActivateLeavesNoEntryInTheSessionKeyring(t *testing.T) {
	live, ring := sessionRing(t)
	name := runVolume(t, "keyring-gone")
	loopDev := libraryVolumeLoop(t, "keyring-gone.img")
	v, key := openAndUnlock(t, loopDev, []byte(canonicalPassphrase))
	desc := keyring.Description(mappingUUIDFor(t, loopDev, name))

	if _, err := live.Search(ring, keyring.KeyType, desc); !keyring.IsAbsent(err) {
		t.Fatalf("fixture: the session keyring already resolves %q (%v)", desc, err)
	}
	planted := make([]byte, 64)
	if _, err := rand.Read(planted); err != nil {
		t.Fatalf("generating the planted payload failed: %v", err)
	}
	id, err := live.Add(keyring.KeyType, desc, planted, ring)
	clear(planted)
	if err != nil {
		t.Fatalf("planting the control entry failed: %v", err)
	}
	removed := false
	removePlanted := func() {
		if !removed {
			_ = live.Revoke(id)
			_ = live.Unlink(id, ring)
			removed = true
		}
	}
	defer removePlanted()

	defer releaseVolume(t, name)
	if err := activateRecorded(v, key, name); !errors.Is(err, dmcrypt.ErrKeyringEntryExists) {
		t.Fatalf("Activate with an entry planted under the mapping's description = %v, want ErrKeyringEntryExists; "+
			"without it this thread and Activate's do not share a session keyring and the absence check proves nothing", err)
	}
	if isActive(name) || !mappingConfirmedGone(name) {
		t.Fatal("the activation refused for the planted entry left its mapping behind")
	}
	if got, err := live.Search(ring, keyring.KeyType, desc); err != nil || got != id {
		t.Fatalf("the refused activation touched the planted entry: search = %d, %v; want %d", got, err, id)
	}

	removePlanted()
	if _, err := live.Search(ring, keyring.KeyType, desc); !keyring.IsAbsent(err) {
		t.Fatalf("the planted entry is still resolvable after removal (%v)", err)
	}
	if err := activateRecorded(v, key, name); err != nil {
		t.Fatalf("Activate failed: %v", err)
	}
	if _, err := live.Search(ring, keyring.KeyType, desc); !keyring.IsAbsent(err) {
		t.Fatalf("after Activate the session keyring still resolves %q (%v)", desc, err)
	}
}

// TestAFailedTableLoadRollsBackTheMappingAndTheKey holds the backing loop
// device open exclusively, so dm-crypt cannot claim it when the table loads
// after the mapping is created. The rollback must leave no mapping, no
// /dev/mapper node and no keyring entry.
func TestAFailedTableLoadRollsBackTheMappingAndTheKey(t *testing.T) {
	live, ring := sessionRing(t)
	name := runVolume(t, "load-fails")
	loopDev := libraryVolumeLoop(t, "load-fails.img")
	v, key := openAndUnlock(t, loopDev, []byte(canonicalPassphrase))
	desc := keyring.Description(mappingUUIDFor(t, loopDev, name))

	hold, err := os.OpenFile(loopDev, os.O_RDWR|os.O_EXCL, 0) // #nosec G304 -- the loop device this test attached
	if err != nil {
		t.Fatalf("opening %s exclusively failed: %v", loopDev, err)
	}
	held := true
	defer func() {
		if held {
			_ = hold.Close()
		}
	}()

	defer releaseVolume(t, name)
	err = activateRecorded(v, key, name)
	if err == nil {
		t.Fatal("Activate succeeded on a backing device held open exclusively")
	}
	for _, kind := range []error{dmcrypt.ErrActive, dmcrypt.ErrStillLive, dmcrypt.ErrKeyringEntryExists} {
		if errors.Is(err, kind) {
			t.Fatalf("Activate = %v; it is %v, not the table load failing", err, kind)
		}
	}
	if !errors.Is(err, unix.EBUSY) {
		t.Fatalf("Activate = %v, want EBUSY from the table load", err)
	}

	if _, err := dmcrypt.Lookup(context.Background(), name); !errors.Is(err, dmcrypt.ErrNotActive) {
		t.Fatalf("Lookup after the failed activation = %v, want ErrNotActive", err)
	}
	if !mappingConfirmedGone(name) {
		t.Fatal("the failed activation left its mapping behind")
	}
	if _, err := os.Lstat("/dev/mapper/" + name); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Lstat of /dev/mapper/%s after the failed activation = %v, want fs.ErrNotExist", name, err)
	}
	if _, err := live.Search(ring, keyring.KeyType, desc); !keyring.IsAbsent(err) {
		t.Fatalf("after the failed activation the session keyring still resolves %q (%v)", desc, err)
	}

	// The exclusive hold was the only cause: without it the same volume
	// activates under the same name.
	held = false
	if err := hold.Close(); err != nil {
		t.Fatalf("closing the exclusive hold failed: %v", err)
	}
	if err := activateRecorded(v, key, name); err != nil {
		t.Fatalf("Activate after the hold was released failed: %v", err)
	}
	releaseVolume(t, name)
}

func TestAStaleMapperNodeIsNotTrusted(t *testing.T) {
	requireRoot(t)

	pattern := bytes.Repeat([]byte("stale-node-victim "), 1<<14)
	victim, _ := activationLoop(t, "stale-victim.img", 16, pattern)
	before := deviceDigest(t, victim, 16<<20)

	name := runVolume(t, "stale")
	defer releaseVolume(t, name)
	stale := dm.MapperPath("/dev", name)
	if err := os.MkdirAll(dm.MapperDir("/dev"), 0o750); err != nil {
		t.Fatalf("creating %s failed: %v", dm.MapperDir("/dev"), err)
	}
	if err := os.Symlink(victim, stale); err != nil {
		t.Fatalf("planting the stale node failed: %v", err)
	}
	defer func() {
		if target, err := os.Readlink(stale); err == nil && target == victim {
			_ = os.Remove(stale)
		}
	}()

	if isActive(name) {
		t.Error("Lookup trusted the stale node")
	}
	if path, err := mappedPath(t, name); !errors.Is(err, dmcrypt.ErrNotActive) {
		t.Errorf("Lookup = %q, %v; want ErrNotActive", path, err)
	}
	if err := harness.MakeFilesystem(name, "ext4", "pwned"); !errors.Is(err, dmcrypt.ErrNotActive) {
		t.Errorf("MakeFilesystem = %v; want ErrNotActive", err)
	}
	if deviceDigest(t, victim, 16<<20) != before {
		t.Fatal("the device behind the stale node was modified")
	}

	loopDev := libraryVolumeLoop(t, "stale-volume.img")
	v, key := openAndUnlock(t, loopDev, []byte(canonicalPassphrase))

	if err := activateRecorded(v, key, name); err != nil {
		t.Fatalf("Activate under a name with a stale node failed: %v", err)
	}
	info, err := devmapper.InfoByName(name)
	if err != nil {
		t.Fatalf("dm lookup failed: %v", err)
	}
	path, err := mappedPath(t, name)
	if err != nil {
		t.Fatalf("Lookup after the activation failed: %v", err)
	}
	if !dm.IsOurNode(blockNodeRdev, path, info) || !dm.IsOurNode(blockNodeRdev, stale, info) {
		t.Fatalf("after the activation, %s / %s do not name the mapping", path, stale)
	}
	if deviceDigest(t, victim, 16<<20) != before {
		t.Fatal("the device behind the stale node was modified")
	}
}

func TestAnInterruptedCryptsetupReencryptIsRefusedForActivation(t *testing.T) {
	requireRoot(t)
	requireCryptsetupDeclared(t)

	const passphrase = "reencrypt-interrupted"
	loopDev, _ := activationLoop(t, "reencrypt.img", 96, nil)
	cryptsetupRun(t, passphrase, "luksFormat", "--type", "luks2", "--batch-mode",
		"--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", "--key-file", "-", loopDev)

	cmd := exec.Command("cryptsetup", "reencrypt", "--batch-mode", // #nosec G204 -- test constants and a test-owned loop device
		"--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
		"--resilience", "journal", "--hotzone-size", "64k", "--key-file", "-", loopDev)
	cmd.Stdin = strings.NewReader(passphrase)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting cryptsetup reencrypt failed: %v", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	var midway bool
	for range 2000 {
		if _, metadata, err := harness.ReadHeader(loopDev); err == nil &&
			metadata.Config.Requirements != nil && len(metadata.Segments) > 1 {
			midway = true
			break
		}
		select {
		case err := <-exited:
			t.Fatalf("cryptsetup reencrypt finished (%v) before it could be interrupted:\n%s", err, output.String())
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := cmd.Process.Signal(unix.SIGKILL); err != nil {
		t.Fatalf("killing cryptsetup failed: %v", err)
	}
	<-exited
	if !midway {
		t.Fatalf("the header never showed the reencryption under way:\n%s", output.String())
	}

	// The kill can land mid-way through cryptsetup rewriting the primary
	// copy, so read the copy cryptsetup itself would use.
	_, metadata, err := harness.ReadCurrentHeader(loopDev)
	if err != nil {
		t.Fatalf("ReadCurrentHeader after the interruption failed: %v", err)
	}
	if metadata.Config.Requirements == nil || len(metadata.Config.Requirements.Mandatory) == 0 ||
		metadata.Config.Requirements.Mandatory[0] != "online-reencrypt-v2" {
		t.Fatalf("the interrupted container declares %+v, want online-reencrypt-v2", metadata.Config.Requirements)
	}
	if len(metadata.Segments) < 2 {
		t.Fatalf("the interrupted container has %d segment(s); it is not mid-reencryption", len(metadata.Segments))
	}

	name := runVolume(t, "reencrypt")
	defer releaseVolume(t, name)

	v, err := luks2.Open(context.Background(), loopDev)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = v.Close() }()
	pass, err := enclave.NewMemoryCopy([]byte(passphrase))
	if err != nil {
		t.Fatalf("could not hold the passphrase in protected memory: %v", err)
	}
	defer func() { _ = pass.Destroy() }()

	_, err = v.Unlock(context.Background(), pass)
	if !errors.Is(err, luks2.ErrUnsupportedRequirement) {
		t.Fatalf("Unlock = %v, want ErrUnsupportedRequirement for a container mid-reencryption", err)
	}
	if isActive(name) {
		t.Fatal("a mapping exists after the refused unlock")
	}
}

func TestAnUnboundCryptsetupKeyslotDoesNotActivate(t *testing.T) {
	requireRoot(t)
	requireCryptsetupDeclared(t)

	const passphrase = "bound-passphrase-1"
	const unbound = "unbound-passphrase-1"
	loopDev, _ := activationLoop(t, "unbound.img", 32, nil)
	cryptsetupRun(t, passphrase, "luksFormat", "--type", "luks2", "--batch-mode",
		"--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", "--key-file", "-", loopDev)
	keyFile := filepath.Join(t.TempDir(), "unbound.key")
	if err := os.WriteFile(keyFile, []byte(unbound), 0o600); err != nil {
		t.Fatalf("writing the key file failed: %v", err)
	}
	cryptsetupRun(t, "", "luksAddKey", "--batch-mode", "--unbound", "--key-size", "512",
		"--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", loopDev, keyFile)

	name := runVolume(t, "unbound")
	defer releaseVolume(t, name)

	v, err := luks2.Open(context.Background(), loopDev)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = v.Close() }()

	unboundPass, err := enclave.NewMemoryCopy([]byte(unbound))
	if err != nil {
		t.Fatalf("could not hold the passphrase in protected memory: %v", err)
	}
	defer func() { _ = unboundPass.Destroy() }()
	if _, err := v.Unlock(context.Background(), unboundPass); !errors.Is(err, luks2.ErrWrongKey) {
		t.Fatalf("Unlock with the unbound keyslot's passphrase = %v, want ErrWrongKey", err)
	}
	if isActive(name) {
		t.Fatal("the unbound key was mapped")
	}

	boundPass, err := enclave.NewMemoryCopy([]byte(passphrase))
	if err != nil {
		t.Fatalf("could not hold the passphrase in protected memory: %v", err)
	}
	defer func() { _ = boundPass.Destroy() }()
	key, err := v.Unlock(context.Background(), boundPass)
	if err != nil {
		t.Fatalf("Unlock with the bound passphrase failed: %v", err)
	}
	defer key.Destroy()
	if err := activateRecorded(v, key, name); err != nil {
		t.Fatalf("Activate with the bound passphrase's key failed: %v", err)
	}
}
