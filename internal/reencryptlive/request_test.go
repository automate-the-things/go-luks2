//go:build !integration

package reencryptlive

import (
	"context"
	"testing"
)

// TestMappingRequestTravelsInTheContext checks that a context asks for a
// live rotation only after WithMapping.
func TestMappingRequestTravelsInTheContext(t *testing.T) {
	if got := MappingFrom(context.Background()); got != "" {
		t.Fatalf("MappingFrom(plain context) = %q, want none", got)
	}
	ctx, cancel := context.WithCancel(WithMapping(context.Background(), "vol"))
	defer cancel()
	if got := MappingFrom(ctx); got != "vol" {
		t.Fatalf("MappingFrom = %q, want vol", got)
	}
}

// TestInstallTravelsInTheContext checks that a context carries an install
// callback only after WithInstall, and only for its own target type.
func TestInstallTravelsInTheContext(t *testing.T) {
	type target struct{ n int }
	if InstallFrom[target](context.Background()) != nil {
		t.Fatal("a plain context carries an install callback")
	}
	got := 0
	ctx := WithInstall(context.Background(), func(_ string, tg *target) error { got = tg.n; return nil })
	if InstallFrom[int](ctx) != nil {
		t.Fatal("the callback is returned for another target type")
	}
	install := InstallFrom[target](ctx)
	if install == nil {
		t.Fatal("the context lost its install callback")
	}
	if err := install("uuid", &target{n: 7}); err != nil || got != 7 {
		t.Fatalf("install = %v with %d, want nil with 7", err, got)
	}
}
