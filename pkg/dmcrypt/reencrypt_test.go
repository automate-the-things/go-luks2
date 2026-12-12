//go:build !integration

package dmcrypt

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	devmapper "github.com/anatol/devmapper.go"
	"github.com/jeremyhahn/go-enclave"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/reencryptlive"
)

const liveHeaderUUID = "6f1c1f0a-2b3c-4d5e-8f90-a1b2c3d4e5f6"

func liveLayout(t *testing.T) reencryptlive.Layout {
	t.Helper()
	key := func(b byte) enclave.ByteAccess {
		e, err := enclave.NewMemoryCopy([]byte{b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b})
		if err != nil {
			t.Fatalf("key: %v", err)
		}
		t.Cleanup(func() { e.Destroy() })
		return e
	}
	return reencryptlive.Layout{
		Major: 7, Minor: 3,
		Offset: 16 << 20,
		Length: 8 << 20,
		Flags:  []string{"allow_discards"},
		Old:    reencryptlive.Side{Cipher: "aes-xts-plain64", IVTweak: 0, SectorSize: 512, Key: key(1)},
		New:    reencryptlive.Side{Cipher: "aes-cbc-essiv:sha256", IVTweak: 0, SectorSize: 512, Key: key(2)},
	}
}

func liveFakes(t *testing.T, name string) (*fakeDeviceMapper, *fakeKeyring) {
	t.Helper()
	f := newFakeDeviceMapper()
	f.targets[name] = mappingUUID(liveHeaderUUID, name)
	// liveLayout's device, mapped over liveLayout's length, held by the
	// mapping alone.
	f.tableDevs = map[string][]string{name: {"7:3"}}
	f.tableSectors = map[string]uint64{name: liveLayout(t).Length / 512}
	f.holderOf = map[string][]string{"7:3": {fmt.Sprintf("dm-%d", unix.Minor(fakeDefaultDevNo))}}
	f.install(t)
	k := &fakeKeyring{}
	k.install(t)
	return f, k
}

func TestOnlineRotationDriverRegistered(t *testing.T) {
	prev := reencryptlive.SetDriver(nil)
	reencryptlive.SetDriver(prev)
	if prev == nil {
		t.Fatal("pkg/dmcrypt did not register the online rotation driver")
	}
}

func TestOnlineRotationReloadTables(t *testing.T) {
	f, k := liveFakes(t, "vol")
	l := liveLayout(t)
	m, err := openLive(context.Background(), "vol", liveHeaderUUID, l)
	if err != nil {
		t.Fatalf("openLive: %v", err)
	}
	if err := m.Suspend(context.Background()); err != nil {
		t.Fatalf("Suspend: %v", err)
	}
	if len(f.suspended) != 1 || f.suspended[0] != "vol" {
		t.Fatalf("suspended %v, want [vol]", f.suspended)
	}
	for _, tc := range []struct {
		done uint64
		want []devmapper.CryptTable
	}{
		{0, []devmapper.CryptTable{{Start: 0, Length: 8 << 20, BackendOffset: 16 << 20, Encryption: "aes-xts-plain64"}}},
		{1 << 20, []devmapper.CryptTable{
			{Start: 0, Length: 1 << 20, BackendOffset: 16 << 20, Encryption: "aes-cbc-essiv:sha256"},
			{Start: 1 << 20, Length: 7 << 20, BackendOffset: 17 << 20, Encryption: "aes-xts-plain64", IVTweak: 2048},
		}},
		// A final zone past the mapped length (a tail short of a sector) maps all of it new.
		{9 << 20, []devmapper.CryptTable{{Start: 0, Length: 8 << 20, BackendOffset: 16 << 20, Encryption: "aes-cbc-essiv:sha256"}}},
	} {
		f.loaded = nil
		if err := m.Reload(context.Background(), tc.done); err != nil {
			t.Fatalf("Reload(%d): %v", tc.done, err)
		}
		if len(f.loaded) != len(tc.want) {
			t.Fatalf("Reload(%d) loaded %d targets, want %d", tc.done, len(f.loaded), len(tc.want))
		}
		for i, w := range tc.want {
			got := f.loaded[i].(devmapper.CryptTable)
			if got.Start != w.Start || got.Length != w.Length || got.BackendOffset != w.BackendOffset ||
				got.Encryption != w.Encryption || got.IVTweak != w.IVTweak || got.BackendDevice != "7:3" ||
				got.SectorSize != 512 || len(got.Key) != 0 || got.KeyID == "" || len(got.Flags) != 1 {
				t.Fatalf("Reload(%d) target %d = %+v, want %+v", tc.done, i, got, w)
			}
		}
		if n := k.linkedKeys(memorySessionRing); n != 0 {
			t.Fatalf("Reload(%d) left %d keys in the keyring", tc.done, n)
		}
	}
}

func TestOnlineRotationRefusals(t *testing.T) {
	ctx := context.Background()
	f, _ := liveFakes(t, "vol")
	f.targets["other"] = mappingUUID("00000000-0000-0000-0000-000000000000", "other")
	l := liveLayout(t)
	if _, err := openLive(ctx, "missing", liveHeaderUUID, l); !errors.Is(err, ErrNotActive) {
		t.Fatalf("a missing mapping: %v, want ErrNotActive", err)
	}
	if _, err := openLive(ctx, "other", liveHeaderUUID, l); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("another volume's mapping: %v, want ErrInvalidArgument", err)
	}
	if _, err := openLive(ctx, "bad/name", liveHeaderUUID, l); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("an invalid name: %v, want ErrInvalidName", err)
	}
	short := l
	short.Length = 1000
	if _, err := openLive(ctx, "vol", liveHeaderUUID, short); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("a partial-sector length: %v, want ErrInvalidArgument", err)
	}

	m, err := openLive(ctx, "vol", liveHeaderUUID, l)
	if err != nil {
		t.Fatalf("openLive: %v", err)
	}
	f.suspendErr = errors.New("suspend failed")
	if err := m.Suspend(ctx); err == nil {
		t.Fatal("Suspend hid a device-mapper failure")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := m.Suspend(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("Suspend on a canceled context: %v", err)
	}
	f.loadErr = errors.New("load failed")
	if err := m.Reload(ctx, 0); err == nil {
		t.Fatal("Reload hid a load failure")
	}
	f.loadErr, f.resumeErr = nil, errors.New("resume failed")
	if err := m.Reload(ctx, 0); err == nil {
		t.Fatal("Reload hid a resume failure")
	}
}

// A mapping that carries this volume's UUID but whose live table maps
// another device is refused before any suspend or load; a table on the
// device being re-encrypted opens.
func TestOnlineRotationRefusesALiveTableOnAnotherDevice(t *testing.T) {
	ctx := context.Background()
	f, _ := liveFakes(t, "vol")
	l := liveLayout(t)
	for name, devs := range map[string][]string{
		"another device":            {"7:4"},
		"one target elsewhere":      {"7:3", "8:1"},
		"an empty table":            nil,
		"another major, same minor": {"8:3"},
	} {
		t.Run(name, func(t *testing.T) {
			f.tableDevs["vol"] = devs
			m, err := openLive(ctx, "vol", liveHeaderUUID, l)
			if !errors.Is(err, errs.ErrInvalidArgument) || m != nil {
				t.Fatalf("openLive over %v = %v, %v; want ErrInvalidArgument", devs, m, err)
			}
			if len(devs) > 0 && !strings.Contains(err.Error(), "7:3") {
				t.Fatalf("the refusal does not name the device being re-encrypted: %v", err)
			}
			if len(f.suspended) != 0 || len(f.loaded) != 0 {
				t.Fatalf("a refused mapping saw %d suspends and %d loads", len(f.suspended), len(f.loaded))
			}
		})
	}
	f.tableDevs["vol"] = []string{"7:3"}
	f.tableErr = errors.New("table status failed")
	if _, err := openLive(ctx, "vol", liveHeaderUUID, l); err == nil {
		t.Fatal("openLive hid a table status failure")
	}
	f.tableErr = nil
	if _, err := openLive(ctx, "vol", liveHeaderUUID, l); err != nil {
		t.Fatalf("openLive over the matching device: %v", err)
	}
	if len(f.suspended) != 0 || len(f.loaded) != 0 {
		t.Fatalf("openLive itself suspended %d / loaded %d", len(f.suspended), len(f.loaded))
	}
}
