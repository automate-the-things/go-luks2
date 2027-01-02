package reencryptlive

import "context"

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
