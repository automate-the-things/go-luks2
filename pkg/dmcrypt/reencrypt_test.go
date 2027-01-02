//go:build !integration

package dmcrypt

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	devmapper "github.com/anatol/devmapper.go"
	"github.com/jeremyhahn/go-enclave"
	"golang.org/x/sys/unix"

	dmpkg "github.com/jeremyhahn/go-luks2/internal/dm"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	keyringpkg "github.com/jeremyhahn/go-luks2/internal/keyring"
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
	f.tableBase = map[string]uint64{name: liveLayout(t).Offset / 512}
	// The table Activate loads: the old key's cipher, the segment's IV
	// numbering and flags.
	f.tableCrypt = map[string]dmpkg.LiveTarget{name: {Cipher: "aes-xts-plain64", Options: []string{"allow_discards"}}}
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
		{8 << 20, []devmapper.CryptTable{{Start: 0, Length: 8 << 20, BackendOffset: 16 << 20, Encryption: "aes-cbc-essiv:sha256"}}},
	} {
		f.loaded = nil
		// The keys go to the private session ring the load joins, a new
		// serial on every load: that ring, not the process's, must hold
		// them during the load and be empty after it.
		loadRing, during := 0, 0
		f.onLoad = func(string, string, []devmapper.Table) {
			loadRing = k.session
			during = k.linkedKeys(loadRing)
		}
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
		if loadRing == 0 || loadRing == memorySessionRing || during != len(tc.want) {
			t.Fatalf("Reload(%d) loaded from ring %#x holding %d keys, want a private ring holding %d", tc.done, loadRing, during, len(tc.want))
		}
		if n := k.linkedKeys(loadRing); n != 0 {
			t.Fatalf("Reload(%d) left %d keys in the ring of the load", tc.done, n)
		}
	}
	f.onLoad = nil
}

// TestOnlineRotationReloadReleasesKeysOnAFailedLoad: a refused table load
// still unlinks both keys from the private ring that held them.
func TestOnlineRotationReloadReleasesKeysOnAFailedLoad(t *testing.T) {
	f, k := liveFakes(t, "vol")
	m, err := openLive(context.Background(), "vol", liveHeaderUUID, liveLayout(t))
	if err != nil {
		t.Fatalf("openLive: %v", err)
	}
	loadRing, during := 0, 0
	f.onLoad = func(string, string, []devmapper.Table) {
		loadRing = k.session
		during = k.linkedKeys(loadRing)
	}
	f.loadErr = errors.New("load refused")
	if err := m.Reload(context.Background(), 1<<20); err == nil {
		t.Fatal("Reload with a refused load succeeded")
	}
	if loadRing == 0 || loadRing == memorySessionRing || during != 2 {
		t.Fatalf("the load used ring %#x holding %d keys, want a private ring holding 2", loadRing, during)
	}
	if n := k.linkedKeys(loadRing); n != 0 {
		t.Fatalf("a failed load left %d keys in the ring of the load", n)
	}
}

// TestOnlineRotationReloadRefusesAnOutOfRangeBoundary: a prefix past the
// mapped length, or inside a sector, is refused before any table loads or
// the mapping resumes; it is never clamped to an all-new table.
func TestOnlineRotationReloadRefusesAnOutOfRangeBoundary(t *testing.T) {
	f, _ := liveFakes(t, "vol")
	m, err := openLive(context.Background(), "vol", liveHeaderUUID, liveLayout(t))
	if err != nil {
		t.Fatalf("openLive: %v", err)
	}
	for _, done := range []uint64{9 << 20, 8<<20 + 512, 1000} {
		f.loaded, f.resumed = nil, nil
		if err := m.Reload(context.Background(), done); !errors.Is(err, errs.ErrInvalidArgument) {
			t.Fatalf("Reload(%d): %v, want ErrInvalidArgument", done, err)
		}
		if len(f.loaded) != 0 || len(f.resumed) != 0 {
			t.Fatalf("Reload(%d) loaded %d targets and resumed %v", done, len(f.loaded), f.resumed)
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

// A table on the right device whose targets map other device sectors than
// the data segment's (shifted, or two extents swapped) is refused: the first
// reload would move the filesystem onto the header's offsets.
func TestOnlineRotationRefusesATableOnOtherSectors(t *testing.T) {
	ctx := context.Background()
	f, _ := liveFakes(t, "vol")
	l := liveLayout(t)
	base, n := l.Offset/512, l.Length/512
	for name, targets := range map[string][]dmpkg.LiveTarget{
		"shifted": {{Start: 0, Length: n, Device: "7:3", Offset: base + 8}},
		"swapped": {
			{Start: 0, Length: n / 2, Device: "7:3", Offset: base + n/2},
			{Start: n / 2, Length: n / 2, Device: "7:3", Offset: base},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f.tableTargets = map[string][]dmpkg.LiveTarget{"vol": targets}
			if _, err := openLive(ctx, "vol", liveHeaderUUID, l); !errors.Is(err, errs.ErrInvalidArgument) {
				t.Fatalf("openLive = %v, want ErrInvalidArgument", err)
			}
			if err := checkLive(ctx, "vol", liveHeaderUUID, layoutTarget(l)); !errors.Is(err, errs.ErrInvalidArgument) {
				t.Fatalf("checkLive = %v, want ErrInvalidArgument", err)
			}
		})
	}
	opts := []string{"allow_discards"}
	f.tableTargets = map[string][]dmpkg.LiveTarget{"vol": {
		{Start: 0, Length: n / 2, Device: "7:3", Offset: base, Cipher: "aes-xts-plain64", Options: opts},
		{Start: n / 2, Length: n / 2, Device: "7:3", Offset: base + n/2, Cipher: "aes-xts-plain64", IVOffset: n / 2, Options: opts},
	}}
	if _, err := openLive(ctx, "vol", liveHeaderUUID, l); err != nil {
		t.Fatalf("openLive of a split table in place: %v", err)
	}
	if len(f.suspended) != 0 || len(f.loaded) != 0 {
		t.Fatalf("a check suspended %d / loaded %d", len(f.suspended), len(f.loaded))
	}
}

// A read-only mapping is refused: a reload would load it read-write. A
// mapping made read-only during the run is refused at the next zone, and
// resumed untouched.
func TestOnlineRotationRefusesAReadOnlyMapping(t *testing.T) {
	ctx := context.Background()
	f, _ := liveFakes(t, "vol")
	l := liveLayout(t)
	f.tableReadOnly = map[string]bool{"vol": true}
	if _, err := openLive(ctx, "vol", liveHeaderUUID, l); !errors.Is(err, errs.ErrInvalidArgument) || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("openLive of a read-only mapping = %v, want ErrInvalidArgument", err)
	}
	f.tableReadOnly = nil
	m, err := openLive(ctx, "vol", liveHeaderUUID, l)
	if err != nil {
		t.Fatalf("openLive: %v", err)
	}
	f.tableReadOnly = map[string]bool{"vol": true}
	if err := m.Suspend(ctx); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("Suspend of a mapping turned read-only = %v, want ErrInvalidArgument", err)
	}
	if len(f.resumed) != 1 || len(f.loaded) != 0 {
		t.Fatalf("a refused zone resumed %d times and loaded %d tables; want 1 resume, no load", len(f.resumed), len(f.loaded))
	}
}

// A holder stacked on the device after the rotation opened is refused at
// the next zone, with the mapping suspended so its I/O is stopped, before
// anything is rewritten; the mapping is resumed as it was.
func TestOnlineRotationRechecksTheSoleHolderAtEachZone(t *testing.T) {
	ctx := context.Background()
	f, _ := liveFakes(t, "vol")
	m, err := openLive(ctx, "vol", liveHeaderUUID, liveLayout(t))
	if err != nil {
		t.Fatalf("openLive: %v", err)
	}
	f.holderOf["7:3"] = append(f.holderOf["7:3"], "dm-99")
	if err := m.Suspend(ctx); !errors.Is(err, ErrBusy) {
		t.Fatalf("Suspend with a second holder = %v, want ErrBusy", err)
	}
	if len(f.suspended) != 1 || len(f.resumed) != 1 || len(f.loaded) != 0 {
		t.Fatalf("suspended %d, resumed %d, loaded %d; want 1, 1, 0", len(f.suspended), len(f.resumed), len(f.loaded))
	}
}

// Each table load runs in a private session keyring, so an entry a killed
// process left under the same description in the shared session keyring
// does not block the load; a failure to join one fails the load.
func TestOnlineRotationLoadsInAPrivateKeyring(t *testing.T) {
	ctx := context.Background()
	_, k := liveFakes(t, "vol")
	l := liveLayout(t)
	m, err := openLive(ctx, "vol", liveHeaderUUID, l)
	if err != nil {
		t.Fatalf("openLive: %v", err)
	}
	// The leftover of a process killed between key insertion and release.
	uuid := mappingUUID(liveHeaderUUID, "vol")
	for _, tag := range []string{"-old", "-new"} {
		if _, err := k.add(keyringpkg.KeyType, keyringpkg.Description(uuid+tag), []byte{1}, memorySessionRing); err != nil {
			t.Fatalf("seed a stale key: %v", err)
		}
	}
	if err := m.Reload(ctx, l.Length/2); err != nil {
		t.Fatalf("Reload with a stale key in the shared session keyring: %v", err)
	}
	if k.joined != 2 {
		t.Fatalf("joined %d private keyrings, want 2: the probe's and the load's", k.joined)
	}
	k.joinErr = errors.New("join refused")
	if err := m.Reload(ctx, l.Length); err == nil {
		t.Fatal("Reload hid a failure to join a private keyring")
	}
}

// TestOnlineRotationCheckRefusesANameActivateRefuses: the check a rotation
// runs before its first write refuses an invalid mapping name.
func TestOnlineRotationCheckRefusesANameActivateRefuses(t *testing.T) {
	f, _ := liveFakes(t, "vol")
	target := layoutTarget(liveLayout(t))
	for _, name := range []string{"bad/name", "has space", "..", strings.Repeat("n", MaxNameLength+1)} {
		if err := ValidateName(name); !errors.Is(err, ErrInvalidName) {
			t.Fatalf("ValidateName(%q) = %v, want ErrInvalidName", name, err)
		}
		if err := reencryptlive.Check(context.Background(), name, liveHeaderUUID, target); !errors.Is(err, ErrInvalidName) {
			t.Fatalf("Check(%q) = %v, want ErrInvalidName", name, err)
		}
	}
	if len(f.suspended) != 0 || len(f.loaded) != 0 {
		t.Fatalf("Check suspended %d / loaded %d", len(f.suspended), len(f.loaded))
	}
}

func TestOnlineRotationCheckerRegistered(t *testing.T) {
	prev := reencryptlive.SetChecker(nil)
	reencryptlive.SetChecker(prev)
	if prev == nil {
		t.Fatal("pkg/dmcrypt did not register the online rotation checker")
	}
	f, _ := liveFakes(t, "vol")
	l := liveLayout(t)
	target := layoutTarget(l)
	if err := reencryptlive.Check(context.Background(), "vol", liveHeaderUUID, target); err != nil {
		t.Fatalf("Check of the volume's own mapping: %v", err)
	}
	f.tableSectors["vol"]--
	if err := reencryptlive.Check(context.Background(), "vol", liveHeaderUUID, target); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("Check of a shorter mapping: %v, want ErrInvalidArgument", err)
	}
	if len(f.suspended) != 0 || len(f.loaded) != 0 {
		t.Fatalf("Check suspended %d / loaded %d", len(f.suspended), len(f.loaded))
	}
}

// TestOnlineRotationRefusesAnotherLength refuses a live table that maps
// more or less than the rotated length: a reload would resize the device.
func TestOnlineRotationRefusesAnotherLength(t *testing.T) {
	ctx := context.Background()
	f, _ := liveFakes(t, "vol")
	l := liveLayout(t)
	sectors := l.Length / 512
	for name, n := range map[string]uint64{"shorter": sectors - 8, "longer": sectors + 8, "empty": 0} {
		t.Run(name, func(t *testing.T) {
			f.tableSectors["vol"] = n
			if m, err := openLive(ctx, "vol", liveHeaderUUID, l); !errors.Is(err, errs.ErrInvalidArgument) || m != nil {
				t.Fatalf("openLive over %d sectors = %v, %v; want ErrInvalidArgument", n, m, err)
			}
		})
	}
	f.tableSectors["vol"] = sectors
	if _, err := openLive(ctx, "vol", liveHeaderUUID, l); err != nil {
		t.Fatalf("openLive over the rotated length: %v", err)
	}
}

// TestOnlineRotationRefusesAnotherHolder requires the mapping to be the
// backing device's only holder.
func TestOnlineRotationRefusesAnotherHolder(t *testing.T) {
	ctx := context.Background()
	f, _ := liveFakes(t, "vol")
	l := liveLayout(t)
	own := fmt.Sprintf("dm-%d", unix.Minor(fakeDefaultDevNo))
	for name, holders := range map[string][]string{
		"another mapping too": {own, "dm-99"},
		"another mapping":     {"dm-99"},
		"no holder":           nil,
	} {
		t.Run(name, func(t *testing.T) {
			f.holderOf["7:3"] = holders
			if m, err := openLive(ctx, "vol", liveHeaderUUID, l); !errors.Is(err, ErrBusy) || m != nil {
				t.Fatalf("openLive held by %v = %v, %v; want ErrBusy", holders, m, err)
			}
		})
	}
	f.holderOf["7:3"] = []string{own}
	f.holdersErr = errors.New("sysfs unreadable")
	if _, err := openLive(ctx, "vol", liveHeaderUUID, l); !errors.Is(err, f.holdersErr) {
		t.Fatalf("openLive hid a holders failure: %v", err)
	}
	f.holdersErr = nil
	if _, err := openLive(ctx, "vol", liveHeaderUUID, l); err != nil {
		t.Fatalf("openLive held by the mapping alone: %v", err)
	}
}

// TestOnlineRotationRechecksTheMappingBeforeEachStep refuses to suspend or
// reload a name that now resolves to another device or UUID.
func TestOnlineRotationRechecksTheMappingBeforeEachStep(t *testing.T) {
	ctx := context.Background()
	for _, step := range []string{"suspend", "reload"} {
		for _, change := range []string{"devno", "uuid", "gone"} {
			t.Run(step+"/"+change, func(t *testing.T) {
				f, _ := liveFakes(t, "vol")
				m, err := openLive(ctx, "vol", liveHeaderUUID, liveLayout(t))
				if err != nil {
					t.Fatalf("openLive: %v", err)
				}
				if step == "reload" {
					if err := m.Suspend(ctx); err != nil {
						t.Fatalf("Suspend: %v", err)
					}
				}
				want := ErrDeviceChanged
				switch change {
				case "devno":
					f.devNos["vol"] = fakeDefaultDevNo + 1
				case "uuid":
					f.targets["vol"] = mappingUUID("another-volume", "vol")
				case "gone":
					delete(f.targets, "vol")
					want = ErrNotActive
				}
				suspends, loads := len(f.suspended), len(f.loaded)
				if step == "suspend" {
					err = m.Suspend(ctx)
				} else {
					err = m.Reload(ctx, 0)
				}
				if !errors.Is(err, want) {
					t.Fatalf("%s after a %s change: %v, want %v", step, change, err, want)
				}
				if len(f.suspended) != suspends || len(f.loaded) != loads {
					t.Fatalf("%s acted on a changed mapping", step)
				}
			})
		}
	}
}

// TestOnlineRotationKeepsAnInterruptedRunSuspended: a mapping an interrupted
// run left suspended over a hot zone is never resumed when the check after
// suspend fails (no table recovery has established yet), while a mapping
// this call suspended is resumed as it was.
func TestOnlineRotationKeepsAnInterruptedRunSuspended(t *testing.T) {
	ctx := context.Background()
	for _, fail := range []string{"table", "holders"} {
		for _, pre := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/presuspended=%v", fail, pre), func(t *testing.T) {
				f, _ := liveFakes(t, "vol")
				l := liveLayout(t)
				l.Resume = pre
				m, err := openLive(ctx, "vol", liveHeaderUUID, l)
				if err != nil {
					t.Fatalf("openLive: %v", err)
				}
				if pre {
					f.infoFlags = map[string]uint32{"vol": unix.DM_SUSPEND_FLAG}
				}
				lookup := errors.New("lookup failed")
				if fail == "table" {
					f.tableErr = lookup
				} else {
					f.holdersErr = lookup
				}
				if err := m.Suspend(ctx); !errors.Is(err, lookup) {
					t.Fatalf("Suspend with a failed %s lookup: %v", fail, err)
				}
				if pre && len(f.resumed) != 0 {
					t.Fatalf("resumed %v a mapping an interrupted run left suspended", f.resumed)
				}
				if !pre && (len(f.resumed) != 1 || f.resumed[0] != "vol") {
					t.Fatalf("resumed %v after refusing a mapping this call suspended, want [vol]", f.resumed)
				}
			})
		}
	}
}

// TestOnlineRotationRefusesAPresuspendedMappingOnAFreshStart: a fresh start
// refuses a mapping an administrator suspended, before the header changes;
// the recovery of an interrupted run accepts it.
func TestOnlineRotationRefusesAPresuspendedMappingOnAFreshStart(t *testing.T) {
	ctx := context.Background()
	f, _ := liveFakes(t, "vol")
	f.infoFlags = map[string]uint32{"vol": unix.DM_SUSPEND_FLAG}
	fresh := layoutTarget(liveLayout(t))
	if err := checkLive(ctx, "vol", liveHeaderUUID, fresh); !errors.Is(err, ErrBusy) {
		t.Fatalf("checkLive of a suspended mapping on a fresh start: %v, want ErrBusy", err)
	}
	recovery := fresh
	recovery.Resume = true
	if err := checkLive(ctx, "vol", liveHeaderUUID, recovery); err != nil {
		t.Fatalf("checkLive of a suspended mapping on a recovery: %v", err)
	}
	f.infoFlags = nil
	if err := checkLive(ctx, "vol", liveHeaderUUID, fresh); err != nil {
		t.Fatalf("checkLive of an active mapping on a fresh start: %v", err)
	}
	if len(f.suspended) != 0 || len(f.resumed) != 0 {
		t.Fatalf("the checker suspended %v and resumed %v", f.suspended, f.resumed)
	}
}

// TestOnlineRotationRefusesAPendingInactiveTable: a mapping with a table in
// its inactive slot is refused before the rotation takes it (a resume would
// activate that table), and Suspend neither suspends nor resumes it.
func TestOnlineRotationRefusesAPendingInactiveTable(t *testing.T) {
	ctx := context.Background()
	f, _ := liveFakes(t, "vol")
	f.infoFlags = map[string]uint32{"vol": unix.DM_INACTIVE_PRESENT_FLAG}
	if err := checkLive(ctx, "vol", liveHeaderUUID, layoutTarget(liveLayout(t))); !errors.Is(err, ErrBusy) {
		t.Fatalf("checkLive with a pending table: %v, want ErrBusy", err)
	}
	if _, err := openLive(ctx, "vol", liveHeaderUUID, liveLayout(t)); !errors.Is(err, ErrBusy) {
		t.Fatalf("openLive with a pending table: %v, want ErrBusy", err)
	}
	f.infoFlags = nil
	m, err := openLive(ctx, "vol", liveHeaderUUID, liveLayout(t))
	if err != nil {
		t.Fatalf("openLive: %v", err)
	}
	f.infoFlags = map[string]uint32{"vol": unix.DM_INACTIVE_PRESENT_FLAG}
	if err := m.Suspend(ctx); !errors.Is(err, ErrBusy) {
		t.Fatalf("Suspend with a pending table: %v, want ErrBusy", err)
	}
	if len(f.suspended) != 0 || len(f.resumed) != 0 {
		t.Fatalf("Suspend with a pending table suspended %v and resumed %v", f.suspended, f.resumed)
	}
}

// TestOnlineRotationRefusalNeverActivatesATableLoadedMeanwhile: a table an
// administrator loads while this call holds the mapping suspended stays
// pending when the check after suspend refuses: the mapping is not resumed,
// as a resume would put that table into effect.
func TestOnlineRotationRefusalNeverActivatesATableLoadedMeanwhile(t *testing.T) {
	ctx := context.Background()
	f, _ := liveFakes(t, "vol")
	m, err := openLive(ctx, "vol", liveHeaderUUID, liveLayout(t))
	if err != nil {
		t.Fatalf("openLive: %v", err)
	}
	prev := sys.suspendDev
	t.Cleanup(func() { sys.suspendDev = prev })
	sys.suspendDev = func(devNo uint64) error {
		f.infoFlags = map[string]uint32{"vol": unix.DM_SUSPEND_FLAG | unix.DM_INACTIVE_PRESENT_FLAG}
		return prev(devNo)
	}
	f.holdersErr = errors.New("lookup failed")
	err = m.Suspend(ctx)
	if !errors.Is(err, f.holdersErr) || !errors.Is(err, ErrBusy) {
		t.Fatalf("Suspend refused with a table loaded meanwhile: %v, want the lookup error and ErrBusy", err)
	}
	if len(f.resumed) != 0 {
		t.Fatalf("resumed %v, activating a table the rotation did not load", f.resumed)
	}
}

// livePendingTable is the table a reload of liveLayout loads for done bytes,
// as the inactive slot reports it after the process died before the resume.
func livePendingTable(t *testing.T, done uint64) dmpkg.LiveTable {
	t.Helper()
	l := liveLayout(t)
	base := l.Offset / 512
	uuid := mappingUUID(liveHeaderUUID, "vol")
	ref := func(tag string) string {
		return ":32:" + keyringpkg.KeyType + ":" + keyringpkg.Description(uuid+tag)
	}
	var tg []dmpkg.LiveTarget
	if done > 0 {
		tg = append(tg, dmpkg.LiveTarget{Start: 0, Length: done / 512, Device: "7:3", Offset: base,
			Cipher: l.New.Cipher, IVOffset: 0, Options: []string{"allow_discards"}, KeyRef: ref("-new")})
	}
	if done < l.Length {
		tg = append(tg, dmpkg.LiveTarget{Start: done / 512, Length: (l.Length - done) / 512, Device: "7:3", Offset: base + done/512,
			Cipher: l.Old.Cipher, IVOffset: done / 512, Options: []string{"allow_discards"}, KeyRef: ref("-old")})
	}
	return dmpkg.LiveTable{Devices: []string{"7:3"}, Targets: tg, Sectors: l.Length / 512}
}

// TestOnlineRotationRecoveryDiscardsItsOwnPendingTable: the process died
// between DM_TABLE_LOAD and the resume, so the mapping is suspended with
// the run's own table pending. The recovery recognizes that table, discards
// it at the first Suspend, and reloads and resumes the mapping; a fresh start
// still refuses it.
func TestOnlineRotationRecoveryDiscardsItsOwnPendingTable(t *testing.T) {
	ctx := context.Background()
	for _, done := range []uint64{1 << 20, 8 << 20} {
		f, _ := liveFakes(t, "vol")
		f.infoFlags = map[string]uint32{"vol": unix.DM_SUSPEND_FLAG | unix.DM_INACTIVE_PRESENT_FLAG}
		f.inactive = map[string]dmpkg.LiveTable{"vol": livePendingTable(t, done)}
		fresh := liveLayout(t)
		if _, err := openLive(ctx, "vol", liveHeaderUUID, fresh); !errors.Is(err, ErrBusy) {
			t.Fatalf("a fresh start over a pending table: %v, want ErrBusy", err)
		}
		if len(f.cleared) != 0 {
			t.Fatal("a fresh start discarded a pending table")
		}
		recovery := fresh
		recovery.Resume = true
		recovery.Done = done
		if err := checkLive(ctx, "vol", liveHeaderUUID, layoutTarget(recovery)); err != nil {
			t.Fatalf("checkLive of the run's own pending table on a recovery: %v", err)
		}
		if len(f.cleared) != 0 {
			t.Fatal("the checker discarded the pending table")
		}
		m, err := openLive(ctx, "vol", liveHeaderUUID, recovery)
		if err != nil {
			t.Fatalf("openLive on a recovery over the run's own pending table: %v", err)
		}
		if len(f.cleared) != 0 {
			t.Fatal("openLive discarded the pending table; a run that refuses later must have changed nothing")
		}
		if err := m.Suspend(ctx); err != nil {
			t.Fatalf("Suspend of the mapping the interrupted run left suspended: %v", err)
		}
		if len(f.cleared) != 1 || f.infoFlags["vol"]&unix.DM_INACTIVE_PRESENT_FLAG != 0 {
			t.Fatalf("cleared %v; the first Suspend must discard the pending table", f.cleared)
		}
		if err := m.Reload(ctx, done); err != nil {
			t.Fatalf("Reload: %v", err)
		}
		if len(f.resumed) != 1 {
			t.Fatalf("resumed %v, want the recovered mapping resumed once", f.resumed)
		}
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestOnlineRotationRecoveryRefusesAForeignPendingTable: on a recovery, a
// pending table of any shape a reload of the run does not write is refused
// and left in place.
func TestOnlineRotationRecoveryRefusesAForeignPendingTable(t *testing.T) {
	ctx := context.Background()
	for name, mutate := range map[string]func(*dmpkg.LiveTable){
		"cipher":   func(lt *dmpkg.LiveTable) { lt.Targets[0].Cipher = "aes-xts-plain" },
		"device":   func(lt *dmpkg.LiveTable) { lt.Targets[1].Device = "8:1" },
		"length":   func(lt *dmpkg.LiveTable) { lt.Sectors++; lt.Targets[1].Length++ },
		"order":    func(lt *dmpkg.LiveTable) { lt.Targets[0], lt.Targets[1] = lt.Targets[1], lt.Targets[0] },
		"readonly": func(lt *dmpkg.LiveTable) { lt.ReadOnly = true },
		"gap":      func(lt *dmpkg.LiveTable) { lt.Targets[1].Start++ },
		// Same shape under another mapping's keys, or an inline key.
		"foreign key": func(lt *dmpkg.LiveTable) {
			lt.Targets[0].KeyRef = ":32:logon:" + keyringpkg.Description("CRYPT-OTHER-new")
		},
		// The run's own description under another size or key type, or
		// with a field in front of it.
		"key size": func(lt *dmpkg.LiveTable) {
			lt.Targets[0].KeyRef = ":64:" + strings.TrimPrefix(lt.Targets[0].KeyRef, ":32:")
		},
		"key type": func(lt *dmpkg.LiveTable) {
			lt.Targets[0].KeyRef = ":32:user:" + strings.TrimPrefix(lt.Targets[0].KeyRef, ":32:logon:")
		},
		"extra field": func(lt *dmpkg.LiveTable) {
			lt.Targets[1].KeyRef = ":32:other" + lt.Targets[1].KeyRef
		},
		"inline key": func(lt *dmpkg.LiveTable) { lt.Targets[1].KeyRef = "" },
		"swapped keys": func(lt *dmpkg.LiveTable) {
			lt.Targets[0].KeyRef, lt.Targets[1].KeyRef = lt.Targets[1].KeyRef, lt.Targets[0].KeyRef
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := liveFakes(t, "vol")
			f.infoFlags = map[string]uint32{"vol": unix.DM_SUSPEND_FLAG | unix.DM_INACTIVE_PRESENT_FLAG}
			pending := livePendingTable(t, 1<<20)
			mutate(&pending)
			f.inactive = map[string]dmpkg.LiveTable{"vol": pending}
			l := liveLayout(t)
			l.Resume = true
			l.Done = 1 << 20
			if err := checkLive(ctx, "vol", liveHeaderUUID, layoutTarget(l)); !errors.Is(err, ErrBusy) {
				t.Fatalf("checkLive over a foreign pending table: %v, want ErrBusy", err)
			}
			if _, err := openLive(ctx, "vol", liveHeaderUUID, l); !errors.Is(err, ErrBusy) {
				t.Fatalf("openLive over a foreign pending table: %v, want ErrBusy", err)
			}
			if len(f.cleared) != 0 || len(f.resumed) != 0 || len(f.loaded) != 0 {
				t.Fatalf("cleared %v, resumed %v, loaded %d over a foreign pending table", f.cleared, f.resumed, len(f.loaded))
			}
		})
	}
}

// TestOnlineRotationRecoveryKeepsAPendingTableItCannotOwn: a recovery
// clears only a table pending on a mapping the run left suspended, split
// at the boundary the header records. A pending table on a running mapping
// (another manager's load in flight) or one split anywhere else is left in
// place and the recovery refused.
func TestOnlineRotationRecoveryKeepsAPendingTableItCannotOwn(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		flags uint32
		done  uint64
	}{
		"running mapping": {unix.DM_INACTIVE_PRESENT_FLAG, 1 << 20},
		"other boundary":  {unix.DM_SUSPEND_FLAG | unix.DM_INACTIVE_PRESENT_FLAG, 2 << 20},
		"none recorded":   {unix.DM_SUSPEND_FLAG | unix.DM_INACTIVE_PRESENT_FLAG, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := liveFakes(t, "vol")
			f.infoFlags = map[string]uint32{"vol": c.flags}
			f.inactive = map[string]dmpkg.LiveTable{"vol": livePendingTable(t, 1<<20)}
			l := liveLayout(t)
			l.Resume = true
			l.Done = c.done
			if _, err := openLive(ctx, "vol", liveHeaderUUID, l); !errors.Is(err, ErrBusy) {
				t.Fatalf("openLive = %v, want ErrBusy", err)
			}
			if len(f.cleared) != 0 || len(f.resumed) != 0 || len(f.loaded) != 0 {
				t.Fatalf("cleared %v, resumed %v, loaded %d", f.cleared, f.resumed, len(f.loaded))
			}
		})
	}
}

// foreignTable is a pending table of the run's own shape under another
// manager's key.
func foreignTable(t *testing.T) dmpkg.LiveTable {
	t.Helper()
	pending := livePendingTable(t, 1<<20)
	pending.Targets[0].KeyRef = ":32:logon:" + keyringpkg.Description("CRYPT-OTHER-new")
	return pending
}

// TestOnlineRotationReloadRefusesAConcurrentLoad: another manager's table is
// found in each window of a reload. Loaded before this run's DM_TABLE_LOAD, it
// is not replaced; loaded or cleared between the load and the check of the
// pending table, nothing is resumed; loaded after that check, the resume
// activates it, which is detected, and the mapping is suspended again.
func TestOnlineRotationReloadRefusesAConcurrentLoad(t *testing.T) {
	ctx := context.Background()
	load := func(t *testing.T, f *fakeDeviceMapper) {
		if f.inactive == nil {
			f.inactive = map[string]dmpkg.LiveTable{}
		}
		f.inactive["vol"] = foreignTable(t)
		f.setFlags("vol", unix.DM_INACTIVE_PRESENT_FLAG, 0)
	}
	for name, c := range map[string]struct {
		arm             func(t *testing.T, f *fakeDeviceMapper)
		loads, resumes  int
		pending, isLive bool
	}{
		"before the load": {arm: load, pending: true},
		"after the load": {arm: func(t *testing.T, f *fakeDeviceMapper) {
			f.onLoad = func(string, string, []devmapper.Table) { load(t, f) }
		}, loads: 2, pending: true},
		"cleared after the load": {arm: func(_ *testing.T, f *fakeDeviceMapper) {
			f.onLoad = func(string, string, []devmapper.Table) {
				delete(f.inactive, "vol")
				f.setFlags("vol", 0, unix.DM_INACTIVE_PRESENT_FLAG)
			}
		}, loads: 2},
		"before the resume": {arm: func(t *testing.T, f *fakeDeviceMapper) {
			f.onResume = func() { load(t, f) }
		}, loads: 2, resumes: 1, isLive: true},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := liveFakes(t, "vol")
			m, err := openLive(ctx, "vol", liveHeaderUUID, liveLayout(t))
			if err != nil {
				t.Fatalf("openLive: %v", err)
			}
			t.Cleanup(func() { _ = m.Close() })
			if err := m.Suspend(ctx); err != nil {
				t.Fatalf("Suspend: %v", err)
			}
			c.arm(t, f)
			if err := m.Reload(ctx, 1<<20); !errors.Is(err, ErrBusy) {
				t.Fatalf("Reload over a concurrent load = %v, want ErrBusy", err)
			}
			if len(f.loaded) != c.loads || len(f.resumed) != c.resumes {
				t.Fatalf("loaded %d targets and resumed %v, want %d and %d resumes", len(f.loaded), f.resumed, c.loads, c.resumes)
			}
			if got, ok := f.inactive["vol"]; ok != c.pending || ok && !slices.Equal(refs(got), refs(foreignTable(t))) {
				t.Fatalf("pending table %v (%v), want the other manager's: %v", refs(got), ok, c.pending)
			}
			if _, ok := f.promoted["vol"]; ok != c.isLive {
				t.Fatalf("the other manager's table is live: %v, want %v", ok, c.isLive)
			}
			if f.infoFlags["vol"]&unix.DM_SUSPEND_FLAG == 0 {
				t.Fatal("the mapping runs after a refused reload")
			}
			if !c.pending && !c.isLive {
				return
			}
			if err := m.Restore(ctx); !errors.Is(err, ErrBusy) || len(f.resumed) != c.resumes {
				t.Fatalf("Restore over another manager's table = %v (resumed %v), want ErrBusy", err, f.resumed)
			}
		})
	}
}

// refs lists the key references of lt's targets.
func refs(lt dmpkg.LiveTable) []string {
	var r []string
	for _, tg := range lt.Targets {
		r = append(r, tg.KeyRef)
	}
	return r
}

// TestOnlineRotationRestoreAfterAFailedLoad: when the first table load fails,
// the mapping this run suspended goes back to the table it had; one an
// interrupted run left suspended does not.
func TestOnlineRotationRestoreAfterAFailedLoad(t *testing.T) {
	ctx := context.Background()
	for _, pre := range []bool{false, true} {
		t.Run(fmt.Sprintf("presuspended=%v", pre), func(t *testing.T) {
			f, k := liveFakes(t, "vol")
			l := liveLayout(t)
			if pre {
				l.Resume = true
				f.setFlags("vol", unix.DM_SUSPEND_FLAG, 0)
			}
			m, err := openLive(ctx, "vol", liveHeaderUUID, l)
			if err != nil {
				t.Fatalf("openLive: %v", err)
			}
			t.Cleanup(func() { _ = m.Close() })
			if err := m.Restore(ctx); !errors.Is(err, ErrBusy) || len(f.resumed) != 0 {
				t.Fatalf("Restore before any Suspend = %v, resumed %v; want ErrBusy", err, f.resumed)
			}
			if err := m.Suspend(ctx); err != nil {
				t.Fatalf("Suspend: %v", err)
			}
			k.addErr = unix.EDQUOT
			if err := m.Reload(ctx, 0); err == nil {
				t.Fatal("Reload hid a refused keyring entry")
			}
			err = m.Restore(ctx)
			if pre {
				if !errors.Is(err, ErrBusy) || len(f.resumed) != 0 {
					t.Fatalf("Restore of a mapping an interrupted run left suspended = %v, resumed %v; want ErrBusy", err, f.resumed)
				}
				return
			}
			if err != nil || len(f.resumed) != 1 || len(f.loaded) != 0 || f.infoFlags["vol"]&unix.DM_SUSPEND_FLAG != 0 {
				t.Fatalf("Restore = %v, resumed %v, loaded %d; want the mapping running on its own table", err, f.resumed, len(f.loaded))
			}
			if err := m.Restore(ctx); !errors.Is(err, ErrBusy) {
				t.Fatalf("a second Restore = %v, want ErrBusy", err)
			}
		})
	}
}

// TestOnlineRotationProbesTheKeyring: a keyring that takes no entry, or no
// private session ring, is found by the checker and by the open, before any
// suspend; a working one is left empty.
func TestOnlineRotationProbesTheKeyring(t *testing.T) {
	ctx := context.Background()
	for name, fail := range map[string]func(*fakeKeyring){
		"no entry":        func(k *fakeKeyring) { k.addErr = unix.EDQUOT },
		"no private ring": func(k *fakeKeyring) { k.joinErr = unix.EPERM },
		"works":           func(*fakeKeyring) {},
	} {
		t.Run(name, func(t *testing.T) {
			f, k := liveFakes(t, "vol")
			fail(k)
			l := liveLayout(t)
			cerr := checkLive(ctx, "vol", liveHeaderUUID, layoutTarget(l))
			_, oerr := openLive(ctx, "vol", liveHeaderUUID, l)
			if works := name == "works"; (cerr == nil) != works || (oerr == nil) != works {
				t.Fatalf("checkLive = %v, openLive = %v", cerr, oerr)
			}
			if len(f.suspended) != 0 || len(f.loaded) != 0 {
				t.Fatalf("the probe suspended %v and loaded %d tables", f.suspended, len(f.loaded))
			}
			if n := k.linkedKeys(k.session); n != 0 {
				t.Fatalf("the probe left %d entries", n)
			}
		})
	}
}

// TestOnlineRotationRefusesASuspensionTakenDuringTheRun: a suspension the
// rotation did not leave (an administrator's, taken after the preflight or
// between zones) is refused and left in place; only the first suspension
// of a recovery may find the mapping suspended.
func TestOnlineRotationRefusesASuspensionTakenDuringTheRun(t *testing.T) {
	ctx := context.Background()
	t.Run("fresh", func(t *testing.T) {
		f, _ := liveFakes(t, "vol")
		m, err := openLive(ctx, "vol", liveHeaderUUID, liveLayout(t))
		if err != nil {
			t.Fatalf("openLive: %v", err)
		}
		f.infoFlags = map[string]uint32{"vol": unix.DM_SUSPEND_FLAG}
		if err := m.Suspend(ctx); !errors.Is(err, ErrBusy) {
			t.Fatalf("Suspend of a mapping suspended by someone else: %v, want ErrBusy", err)
		}
		if len(f.suspended) != 0 || len(f.resumed) != 0 || len(f.loaded) != 0 {
			t.Fatalf("suspended %v, resumed %v, loaded %d: the administrator's suspension must be left alone", f.suspended, f.resumed, len(f.loaded))
		}
	})
	t.Run("later zone of a recovery", func(t *testing.T) {
		f, _ := liveFakes(t, "vol")
		l := liveLayout(t)
		l.Resume = true
		f.infoFlags = map[string]uint32{"vol": unix.DM_SUSPEND_FLAG}
		m, err := openLive(ctx, "vol", liveHeaderUUID, l)
		if err != nil {
			t.Fatalf("openLive: %v", err)
		}
		if err := m.Suspend(ctx); err != nil {
			t.Fatalf("first Suspend of a recovery: %v", err)
		}
		if err := m.Reload(ctx, 1<<20); err != nil {
			t.Fatalf("Reload: %v", err)
		}
		f.resumed = nil
		// An administrator suspends the mapping after the resume.
		f.setFlags("vol", unix.DM_SUSPEND_FLAG, 0)
		if err := m.Suspend(ctx); !errors.Is(err, ErrBusy) {
			t.Fatalf("a later Suspend finding the mapping suspended: %v, want ErrBusy", err)
		}
		if len(f.resumed) != 0 {
			t.Fatalf("resumed %v an administrator's suspension", f.resumed)
		}
	})
}

// TestOnlineRotationRefusesAnotherCryptConfiguration: a live table over the
// right extents but with another cipher, IV offset or option set is refused
// before the first reload would replace it; a table already split between
// the new and the old key at a zone boundary (an interrupted run) passes.
func TestOnlineRotationRefusesAnotherCryptConfiguration(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]dmpkg.LiveTarget{
		"cipher":          {Cipher: "aes-cbc-plain", Options: []string{"allow_discards"}},
		"iv offset":       {Cipher: "aes-xts-plain64", IVOffset: 8, Options: []string{"allow_discards"}},
		"missing option":  {Cipher: "aes-xts-plain64"},
		"extra option":    {Cipher: "aes-xts-plain64", Options: []string{"allow_discards", "no_read_workqueue"}},
		"other sector sz": {Cipher: "aes-xts-plain64", Options: []string{"allow_discards", "sector_size:4096"}},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := liveFakes(t, "vol")
			f.tableCrypt["vol"] = c
			if _, err := openLive(ctx, "vol", liveHeaderUUID, liveLayout(t)); !errors.Is(err, errs.ErrInvalidArgument) {
				t.Fatalf("openLive over another %s: %v, want ErrInvalidArgument", name, err)
			}
			if err := checkLive(ctx, "vol", liveHeaderUUID, layoutTarget(liveLayout(t))); !errors.Is(err, errs.ErrInvalidArgument) {
				t.Fatalf("checkLive over another %s: %v, want ErrInvalidArgument", name, err)
			}
		})
	}
	t.Run("split", func(t *testing.T) {
		f, _ := liveFakes(t, "vol")
		half := liveLayout(t).Length / 512 / 2
		f.tableTargets = map[string][]dmpkg.LiveTarget{"vol": {
			{Start: 0, Length: half, Device: "7:3", Offset: f.tableBase["vol"], Cipher: "aes-cbc-essiv:sha256", Options: []string{"allow_discards"}},
			{Start: half, Length: half, Device: "7:3", Offset: f.tableBase["vol"] + half, Cipher: "aes-xts-plain64", IVOffset: half, Options: []string{"allow_discards"}},
		}}
		if _, err := openLive(ctx, "vol", liveHeaderUUID, liveLayout(t)); err != nil {
			t.Fatalf("openLive over an interrupted run's split table: %v", err)
		}
	})
}

// A rename of the mapping and a new mapping under its old name, between
// the identity check and the ioctls, cannot redirect them: the load
// addresses the pinned device by number, and the pending table can no
// longer be confirmed under the name before the resume, so the original
// mapping (now under another name) stays suspended with nothing resumed,
// and the replacement is never touched.
func TestOnlineRotationAddressesThePinnedDeviceByNumber(t *testing.T) {
	ctx := context.Background()
	f, _ := liveFakes(t, "vol")
	m, err := openLive(ctx, "vol", liveHeaderUUID, liveLayout(t))
	if err != nil {
		t.Fatalf("openLive: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := m.Suspend(ctx); err != nil {
		t.Fatalf("Suspend: %v", err)
	}
	const replacement = fakeDefaultDevNo + 0x40
	f.onLoad = func(string, string, []devmapper.Table) {
		f.targets["vol-renamed"] = f.targets["vol"]
		f.devNos["vol-renamed"] = fakeDefaultDevNo
		f.devNos["vol"] = replacement
	}
	if err := m.Reload(ctx, 4096); !errors.Is(err, ErrDeviceChanged) {
		t.Fatalf("Reload across a rename = %v, want ErrDeviceChanged", err)
	}
	for _, devs := range [][]uint64{f.suspendedDevs, f.loadedDevs} {
		if len(devs) != 1 || devs[0] != fakeDefaultDevNo {
			t.Fatalf("ioctls addressed devices %#x / %#x, want the pinned %#x only", f.suspendedDevs, f.loadedDevs, uint64(fakeDefaultDevNo))
		}
	}
	if len(f.resumed) != 0 || len(f.resumedDevs) != 0 {
		t.Fatalf("resumed %q, want nothing resumed across the rename", f.resumed)
	}
	if got := len(f.loaded); got != 2 {
		t.Fatalf("loaded %d targets, want 2", got)
	}
	// The next step's check sees the name on another device and refuses.
	if err := m.Suspend(ctx); !errors.Is(err, ErrDeviceChanged) {
		t.Fatalf("Suspend after the rename = %v, want ErrDeviceChanged", err)
	}
	if len(f.suspendedDevs) != 1 {
		t.Fatal("a refused Suspend reached the device")
	}
}

// The mapping stays pinned open from openLive to Close: the device cannot
// be removed (and its number reused) during the run, and Close releases
// it once.
func TestOnlineRotationPinHoldsUntilClose(t *testing.T) {
	ctx := context.Background()
	f, _ := liveFakes(t, "vol")
	m, err := openLive(ctx, "vol", liveHeaderUUID, liveLayout(t))
	if err != nil {
		t.Fatalf("openLive: %v", err)
	}
	if f.pinned[fakeDefaultDevNo] != 1 {
		t.Fatalf("openLive left %d pins on the device, want 1", f.pinned[fakeDefaultDevNo])
	}
	if err := m.Suspend(ctx); err != nil {
		t.Fatalf("Suspend: %v", err)
	}
	if err := m.Reload(ctx, 0); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if err := sys.remove("vol"); !errors.Is(err, unix.EBUSY) || f.pinned[fakeDefaultDevNo] != 1 {
		t.Fatalf("remove of the pinned mapping = %v (pins %d), want EBUSY with the pin held", err, f.pinned[fakeDefaultDevNo])
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := m.Close(); err != nil || f.unpins != 1 || f.pinned[fakeDefaultDevNo] != 0 {
		t.Fatalf("second Close = %v, unpins %d, pins %d; want one release", err, f.unpins, f.pinned[fakeDefaultDevNo])
	}
	if err := sys.remove("vol"); err != nil {
		t.Fatalf("remove after Close: %v", err)
	}
}

// A pin that fails, or a name that moved to another device while the pin
// was opened, refuses the run before any ioctl, and releases the pin.
func TestOnlineRotationRefusesAnUnpinnableMapping(t *testing.T) {
	ctx := context.Background()
	t.Run("pin fails", func(t *testing.T) {
		f, _ := liveFakes(t, "vol")
		f.pinErr = &errs.Error{Kind: ErrDeviceChanged, Detail: "node is another device"}
		if _, err := openLive(ctx, "vol", liveHeaderUUID, liveLayout(t)); !errors.Is(err, ErrDeviceChanged) {
			t.Fatalf("openLive with a failing pin = %v, want ErrDeviceChanged", err)
		}
		if len(f.suspendedDevs)+len(f.loadedDevs)+len(f.resumedDevs) != 0 {
			t.Fatal("a refused openLive reached the device")
		}
	})
	t.Run("renamed while pinning", func(t *testing.T) {
		f, _ := liveFakes(t, "vol")
		f.onPin = func() { f.devNos["vol"] = fakeDefaultDevNo + 1 }
		if _, err := openLive(ctx, "vol", liveHeaderUUID, liveLayout(t)); !errors.Is(err, ErrDeviceChanged) {
			t.Fatalf("openLive with the name moved = %v, want ErrDeviceChanged", err)
		}
		if f.unpins != 1 || f.pinned[fakeDefaultDevNo] != 0 {
			t.Fatalf("a refused openLive left the pin held (unpins %d)", f.unpins)
		}
	})
}

// TestOnlineRotationChecksTheDestinationTable: the check has the kernel load
// the whole segment under the new key and leaves the mapping as it was,
// running on its live table with an empty inactive slot and no key in the
// ring, whether or not the kernel took the table.
func TestOnlineRotationChecksTheDestinationTable(t *testing.T) {
	ctx := context.Background()
	for name, refuse := range map[string]bool{"accepted": false, "refused": true} {
		t.Run(name, func(t *testing.T) {
			f, k := liveFakes(t, "vol")
			l := liveLayout(t)
			if refuse {
				f.refuseCipher = l.New.Cipher
			}
			m, err := openLive(ctx, "vol", liveHeaderUUID, l)
			if err != nil {
				t.Fatalf("openLive: %v", err)
			}
			t.Cleanup(func() { _ = m.Close() })
			ring := 0
			f.onLoad = func(string, string, []devmapper.Table) { ring = k.session }
			if err := m.CheckDestination(ctx); errors.Is(err, unix.ENOENT) != refuse || (err != nil) != refuse {
				t.Fatalf("CheckDestination = %v, want the kernel's refusal: %v", err, refuse)
			}
			if len(f.loaded) != 1 {
				t.Fatalf("loaded %d targets, want the destination alone", len(f.loaded))
			}
			if got := f.loaded[0].(devmapper.CryptTable); got.Encryption != l.New.Cipher || got.Start != 0 || got.Length != l.Length || got.BackendOffset != l.Offset {
				t.Fatalf("loaded %+v, want the whole segment under the new key", got)
			}
			if len(f.suspended)+len(f.resumed) != 0 || f.infoFlags["vol"] != 0 || len(f.inactive) != 0 {
				t.Fatalf("suspended %v, resumed %v, flags %#x, pending %d; want the mapping as it was", f.suspended, f.resumed, f.infoFlags["vol"], len(f.inactive))
			}
			if n := k.linkedKeys(ring); n != 0 {
				t.Fatalf("the check left %d keys in the ring of the load", n)
			}
			// The table for the old key alone still loads: only the
			// destination was refused.
			if err := m.Suspend(ctx); err != nil {
				t.Fatalf("Suspend: %v", err)
			}
			if err := m.Reload(ctx, 0); err != nil {
				t.Fatalf("Reload(0): %v", err)
			}
		})
	}
}

// TestOnlineRotationDiscardsADestinationCheckLeftPending: a run that died
// before it cleared the table it checked leaves it on the running mapping. The
// next run discards exactly that table; the same table with another boundary,
// or on a mapping an administrator suspended, is refused and stays.
func TestOnlineRotationDiscardsADestinationCheckLeftPending(t *testing.T) {
	ctx := context.Background()
	l := liveLayout(t)
	for name, c := range map[string]struct {
		flags  uint32
		done   uint64
		resume bool
		ok     bool
	}{
		"fresh":                 {done: l.Length, ok: true},
		"recovery":              {done: l.Length, resume: true, ok: true},
		"suspended recovery":    {flags: unix.DM_SUSPEND_FLAG, done: l.Length, resume: true, ok: true},
		"fresh, part of a run":  {done: 1 << 20},
		"fresh, suspended":      {flags: unix.DM_SUSPEND_FLAG, done: l.Length},
		"recovery, part of one": {done: 2 << 20, resume: true},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := liveFakes(t, "vol")
			f.infoFlags = map[string]uint32{"vol": c.flags | unix.DM_INACTIVE_PRESENT_FLAG}
			f.inactive = map[string]dmpkg.LiveTable{"vol": livePendingTable(t, c.done)}
			l := liveLayout(t)
			l.Resume, l.Done = c.resume, 1<<20
			cerr := checkLive(ctx, "vol", liveHeaderUUID, layoutTarget(l))
			m, err := openLive(ctx, "vol", liveHeaderUUID, l)
			if !c.ok {
				if !errors.Is(cerr, ErrBusy) || !errors.Is(err, ErrBusy) || len(f.cleared) != 0 {
					t.Fatalf("checkLive = %v, openLive = %v, cleared %v; want ErrBusy with the table left", cerr, err, f.cleared)
				}
				return
			}
			if cerr != nil || err != nil {
				t.Fatalf("checkLive = %v, openLive = %v", cerr, err)
			}
			t.Cleanup(func() { _ = m.Close() })
			if len(f.cleared) != 0 {
				t.Fatal("opening the mapping discarded the table")
			}
			if err := m.CheckDestination(ctx); err != nil {
				t.Fatalf("CheckDestination: %v", err)
			}
			if len(f.cleared) != 2 || len(f.inactive) != 0 || len(f.resumed) != 0 {
				t.Fatalf("cleared %v, pending %d, resumed %v; want the old table and the check's own cleared", f.cleared, len(f.inactive), f.resumed)
			}
		})
	}
}

// TestOnlineRotationDestinationCheckKeepsAnotherManagersTable: a table loaded
// after the check's own is not cleared for it.
func TestOnlineRotationDestinationCheckKeepsAnotherManagersTable(t *testing.T) {
	ctx := context.Background()
	f, _ := liveFakes(t, "vol")
	m, err := openLive(ctx, "vol", liveHeaderUUID, liveLayout(t))
	if err != nil {
		t.Fatalf("openLive: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	f.onLoad = func(string, string, []devmapper.Table) { f.inactive["vol"] = foreignTable(t) }
	if err := m.CheckDestination(ctx); !errors.Is(err, ErrBusy) {
		t.Fatalf("CheckDestination over another manager's load = %v, want ErrBusy", err)
	}
	if got, ok := f.inactive["vol"]; !ok || !slices.Equal(refs(got), refs(foreignTable(t))) || len(f.cleared) != 0 {
		t.Fatalf("pending %v (%v), cleared %v; want the other manager's table left", refs(got), ok, f.cleared)
	}
}
