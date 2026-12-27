package reencryptlive

import "context"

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

// installKey is the context key of an install callback for the target type T.
type installKey[T any] struct{}

// WithInstall returns a context that asks pkg/luks2's Volume.Target to run
// install with the target it computed and the header's UUID while it still
// holds the volume's shared lock, and to return install's error as it is. T
// is pkg/luks2's Target, which this package cannot import. Only pkg/dmcrypt's
// Activate needs it, so it is no part of the public API.
func WithInstall[T any](ctx context.Context, install func(headerUUID string, t *T) error) context.Context {
	return context.WithValue(ctx, installKey[T]{}, install)
}

// InstallFrom returns the callback WithInstall put in ctx, or nil.
func InstallFrom[T any](ctx context.Context) func(headerUUID string, t *T) error {
	install, _ := ctx.Value(installKey[T]{}).(func(string, *T) error)
	return install
}
