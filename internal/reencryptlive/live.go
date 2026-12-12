// Package reencryptlive carries an online key rotation's device-mapper
// steps from pkg/luks2, which runs the rotation, to pkg/dmcrypt, which owns
// the mapping. pkg/dmcrypt imports pkg/luks2, so the call cannot go the
// other way: pkg/dmcrypt registers its driver here when it is linked in.
package reencryptlive

import (
	"context"
	"errors"
	"sync"

	"github.com/jeremyhahn/go-enclave"
)

// ErrNoDriver is returned by Open when no driver is registered: pkg/dmcrypt,
// which drives the live mapping, is not linked into the program.
var ErrNoDriver = errors.New("online reencryption needs pkg/dmcrypt, which drives the live mapping")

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

var (
	mu     sync.RWMutex
	driver Driver
)

// SetDriver registers the driver; pkg/dmcrypt calls it from init. It
// returns the driver it replaced, so a test can restore it.
func SetDriver(d Driver) Driver {
	mu.Lock()
	defer mu.Unlock()
	prev := driver
	driver = d
	return prev
}

// Open opens the mapping through the registered driver. With no driver
// (pkg/dmcrypt not linked in) it fails with ErrNoDriver.
func Open(ctx context.Context, name, headerUUID string, l Layout) (Mapping, error) {
	mu.RLock()
	d := driver
	mu.RUnlock()
	if d == nil {
		return nil, ErrNoDriver
	}
	return d(ctx, name, headerUUID, l)
}
