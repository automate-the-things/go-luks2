package reencryptlive

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
)

type fakeMapping struct{}

func (fakeMapping) Suspend(context.Context) error        { return nil }
func (fakeMapping) Reload(context.Context, uint64) error { return nil }

// withDriver registers d for the test and restores the previous driver.
func withDriver(t *testing.T, d Driver) {
	t.Helper()
	prev := SetDriver(d)
	t.Cleanup(func() { SetDriver(prev) })
}

func TestOpenWithoutDriverFailsWithErrNoDriver(t *testing.T) {
	withDriver(t, nil)
	m, err := Open(context.Background(), "vol", "uuid", Layout{})
	if !errors.Is(err, ErrNoDriver) {
		t.Fatalf("Open error = %v, want ErrNoDriver", err)
	}
	if m != nil {
		t.Fatalf("Open mapping = %v, want nil", m)
	}
}

func TestOpenPassesItsArgumentsToTheDriver(t *testing.T) {
	want := Layout{
		Major: 7, Minor: 3, Offset: 16 << 20, Length: 1 << 20,
		Flags: []string{"allow_discards"},
		Old:   Side{Cipher: "aes-xts-plain64", SectorSize: 512},
		New:   Side{Cipher: "aes-xts-plain64", IVTweak: 8, SectorSize: 4096},
	}
	type ctxKey struct{}
	ctx := context.WithValue(context.Background(), ctxKey{}, "marker")
	var called bool
	withDriver(t, func(c context.Context, name, headerUUID string, l Layout) (Mapping, error) {
		called = true
		if c.Value(ctxKey{}) != "marker" {
			t.Error("driver did not receive the caller's context")
		}
		if name != "vol" || headerUUID != "uuid" {
			t.Errorf("driver got name=%q uuid=%q", name, headerUUID)
		}
		if !reflect.DeepEqual(l, want) {
			t.Errorf("driver got layout %+v, want %+v", l, want)
		}
		return fakeMapping{}, nil
	})
	m, err := Open(ctx, "vol", "uuid", want)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !called {
		t.Fatal("driver was not called")
	}
	if _, ok := m.(fakeMapping); !ok {
		t.Fatalf("Open mapping = %T, want fakeMapping", m)
	}
}

func TestOpenReturnsTheDriverError(t *testing.T) {
	errDriver := errors.New("driver failed")
	withDriver(t, func(context.Context, string, string, Layout) (Mapping, error) {
		return nil, errDriver
	})
	if _, err := Open(context.Background(), "vol", "uuid", Layout{}); !errors.Is(err, errDriver) {
		t.Fatalf("Open error = %v, want the driver's error", err)
	}
}

func TestSetDriverReturnsThePreviousDriver(t *testing.T) {
	withDriver(t, nil)
	first := Driver(func(context.Context, string, string, Layout) (Mapping, error) {
		return fakeMapping{}, nil
	})
	if prev := SetDriver(first); prev != nil {
		t.Fatal("SetDriver over no driver returned a non-nil driver")
	}
	if prev := SetDriver(nil); prev == nil {
		t.Fatal("SetDriver did not return the driver it replaced")
	}
	if _, err := Open(context.Background(), "vol", "uuid", Layout{}); !errors.Is(err, ErrNoDriver) {
		t.Fatalf("Open after clearing the driver = %v, want ErrNoDriver", err)
	}
}

func TestCheckRunsTheRegisteredChecker(t *testing.T) {
	prev := SetChecker(nil)
	t.Cleanup(func() { SetChecker(prev) })
	if err := Check(context.Background(), "vol", "uuid", Target{}); !errors.Is(err, ErrNoDriver) {
		t.Fatalf("Check with no checker = %v, want ErrNoDriver", err)
	}
	refused := errors.New("refused")
	var got Target
	var gotName, gotUUID string
	if p := SetChecker(func(_ context.Context, name, uuid string, tg Target) error {
		gotName, gotUUID, got = name, uuid, tg
		return refused
	}); p != nil {
		t.Fatal("SetChecker over no checker returned a non-nil checker")
	}
	want := Target{Major: 7, Minor: 3, Length: 4096}
	if err := Check(context.Background(), "vol", "uuid", want); !errors.Is(err, refused) {
		t.Fatalf("Check = %v, want the checker's error", err)
	}
	if gotName != "vol" || gotUUID != "uuid" || got != want {
		t.Fatalf("the checker saw %q %q %+v", gotName, gotUUID, got)
	}
	if p := SetChecker(nil); p == nil {
		t.Fatal("SetChecker did not return the checker it replaced")
	}
}

func TestActivationAsReadsBackTheRegisteredHold(t *testing.T) {
	type hold func(int) int
	prev := SetActivation(nil)
	t.Cleanup(func() { SetActivation(prev) })
	if _, ok := ActivationAs[hold](); ok {
		t.Fatal("ActivationAs with no hold registered reported one")
	}
	SetActivation(hold(func(n int) int { return n + 1 }))
	h, ok := ActivationAs[hold]()
	if !ok || h(1) != 2 {
		t.Fatal("ActivationAs did not return the registered hold")
	}
	if _, ok := ActivationAs[func() error](); ok {
		t.Fatal("ActivationAs returned the hold as another type")
	}
	if p := SetActivation(nil); p == nil {
		t.Fatal("SetActivation did not return the hold it replaced")
	}
}

func TestSetDriverAndOpenAreSafeConcurrently(t *testing.T) {
	withDriver(t, nil)
	d := Driver(func(context.Context, string, string, Layout) (Mapping, error) {
		return fakeMapping{}, nil
	})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			SetDriver(d)
		}()
		go func() {
			defer wg.Done()
			if _, err := Open(context.Background(), "vol", "uuid", Layout{}); err != nil && !errors.Is(err, ErrNoDriver) {
				t.Errorf("Open: %v", err)
			}
		}()
	}
	wg.Wait()
}
