// Package reencryptlive carries an online key rotation's device-mapper
// steps from pkg/luks2, which runs the rotation, to pkg/dmcrypt, which owns
// the mapping. pkg/dmcrypt imports pkg/luks2, so the call cannot go the
// other way: pkg/dmcrypt registers its driver here when it is linked in.
package reencryptlive

import (
	"context"
	"sync"

	"github.com/jeremyhahn/go-enclave"
)

// Side is one key's view of the data segment.
type Side struct {
	// Cipher is the dm-crypt cipher specification.
	Cipher string
	// IVTweak is the segment's IV offset in 512-byte sectors.
	IVTweak uint64
	// SectorSize is the encryption sector size in bytes.
	SectorSize uint64
	// Key is the volume key; the driver borrows it only while it loads a
	// table and never keeps a copy.
	Key enclave.ByteAccess
}

// Layout describes the data segment a live mapping covers.
type Layout struct {
	// Major and Minor name the block device that holds the data.
	Major, Minor uint32
	// Offset is the data segment's byte offset on that device.
	Offset uint64
	// Length is the mapped length in bytes, a multiple of both sector sizes.
	Length uint64
	// Flags are the dm-crypt optional parameters of the segment.
	Flags []string
	// Old and New are the keys the rotation moves the data from and to.
	Old, New Side
}

// Mapping is a live dm-crypt mapping an online rotation drives.
type Mapping interface {
	// Suspend blocks the mapping's I/O after flushing what is in flight.
	Suspend(ctx context.Context) error
	// Reload loads a table that maps the first done bytes under the new
	// key and the rest under the old one, and resumes the mapping.
	Reload(ctx context.Context, done uint64) error
}

// Driver opens the active mapping called name, which must be a mapping of
// the volume whose header UUID is headerUUID, for an online rotation.
type Driver func(ctx context.Context, name, headerUUID string, l Layout) (Mapping, error)

// sys holds the registered driver behind its lock; it is the package's one
// piece of state, so the driver is not a package-level seam var.
var sys struct {
	mu      sync.RWMutex
	driver  Driver
	checker Checker
	// activation is pkg/luks2's activation hold; see SetActivation.
	activation any
}

// SetDriver registers the driver; pkg/dmcrypt calls it from init. It
// returns the driver it replaced, so a test can restore it.
func SetDriver(d Driver) Driver {
	sys.mu.Lock()
	defer sys.mu.Unlock()
	prev := sys.driver
	sys.driver = d
	return prev
}

// Open opens the mapping through the registered driver. With no driver
// (pkg/dmcrypt not linked in) it fails with ErrNoDriver.
func Open(ctx context.Context, name, headerUUID string, l Layout) (Mapping, error) {
	sys.mu.RLock()
	d := sys.driver
	sys.mu.RUnlock()
	if d == nil {
		return nil, ErrNoDriver
	}
	return d(ctx, name, headerUUID, l)
}

// Target is what an online run requires of the mapping before it changes
// the header: the block device it must map, and the mapped length.
type Target struct {
	// Major and Minor name the block device that holds the data.
	Major, Minor uint32
	// Offset is the data segment's byte offset on that device: every
	// target must map its logical extent to the same extent of the segment.
	Offset uint64
	// Length is the mapped length in bytes the run will reload.
	Length uint64
}

// Checker checks, without changing anything, that the mapping name is the
// volume's active mapping, maps only t's device over exactly t.Length bytes,
// and is the device's only holder.
type Checker func(ctx context.Context, name, headerUUID string, t Target) error

// SetChecker registers the checker; pkg/dmcrypt calls it from init, next to
// SetDriver. It returns the checker it replaces.
func SetChecker(c Checker) Checker {
	sys.mu.Lock()
	defer sys.mu.Unlock()
	prev := sys.checker
	sys.checker = c
	return prev
}

// Check runs the registered checker; with none it returns ErrNoDriver.
func Check(ctx context.Context, name, headerUUID string, t Target) error {
	sys.mu.RLock()
	c := sys.checker
	sys.mu.RUnlock()
	if c == nil {
		return ErrNoDriver
	}
	return c(ctx, name, headerUUID, t)
}

// SetActivation registers how an activation reads its target and installs
// its table under the volume's device lock; pkg/luks2 calls it from init.
// The call goes from pkg/dmcrypt to pkg/luks2 without a public method:
// pkg/luks2 registers a function of its own types, and pkg/dmcrypt, which
// imports pkg/luks2, reads it back with ActivationAs. It returns the hold it
// replaced.
func SetActivation(hold any) any {
	sys.mu.Lock()
	defer sys.mu.Unlock()
	prev := sys.activation
	sys.activation = hold
	return prev
}

// ActivationAs returns the registered activation hold as an F; ok is false
// when none is registered or it is not an F.
func ActivationAs[F any]() (hold F, ok bool) {
	sys.mu.RLock()
	defer sys.mu.RUnlock()
	hold, ok = sys.activation.(F)
	return hold, ok
}
