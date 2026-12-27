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

// TestTargetHoldReturnsWhatWasRegistered checks the registration round trip.
func TestTargetHoldReturnsWhatWasRegistered(t *testing.T) {
	prev := TargetHold()
	t.Cleanup(func() { SetTargetHold(prev) })
	SetTargetHold(7)
	if got := TargetHold(); got != 7 {
		t.Fatalf("TargetHold = %v, want 7", got)
	}
}
