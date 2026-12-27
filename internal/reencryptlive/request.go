package reencryptlive

import (
	"context"
	"sync"
)

// mappingKey is the context key of the mapping a rotation runs over.
type mappingKey struct{}

// WithMapping returns a context that asks pkg/luks2's Reencrypt and
// ResumeReencrypt to rotate the volume over its active dm-crypt mapping
// name, while it stays open. The request lives here, in an internal
// package, because docs/SPEC.md offers rotation of an inactive volume only:
// no exported field, option or method can make it, and without it an open
// volume is refused.
//
// A failure, or a crash, after a hot zone's data write leaves the mapping
// suspended: neither the old nor the new table maps a half-written zone
// right, so I/O to the volume waits, without a bound, until a
// ResumeReencrypt over the same mapping recovers the zone and reloads and
// resumes it. It is never resumed by a timer, which would expose the
// half-written zone.
func WithMapping(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, mappingKey{}, name)
}

// MappingFrom returns the mapping name WithMapping put in ctx, or "" for a
// rotation of an inactive volume.
func MappingFrom(ctx context.Context) string {
	name, _ := ctx.Value(mappingKey{}).(string)
	return name
}

// targetHold holds the registered hold. Its type names pkg/luks2 types,
// which this package cannot import, so it is kept as any.
var targetHold struct {
	mu   sync.RWMutex
	hold any
}

// SetTargetHold registers pkg/luks2's hold, which reads a volume's target
// and runs a callback with it under the volume's shared lock. pkg/luks2
// calls it from init; pkg/dmcrypt, which imports pkg/luks2, reads it with
// TargetHold.
func SetTargetHold(hold any) {
	targetHold.mu.Lock()
	defer targetHold.mu.Unlock()
	targetHold.hold = hold
}

// TargetHold returns the hold SetTargetHold registered; the caller asserts
// its type.
func TargetHold() any {
	targetHold.mu.RLock()
	defer targetHold.mu.RUnlock()
	return targetHold.hold
}
