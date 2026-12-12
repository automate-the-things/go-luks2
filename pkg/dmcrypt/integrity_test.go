package dmcrypt

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	devmapper "github.com/anatol/devmapper.go"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

const testHeaderUUID = "0b8e6c0e-8a4e-4b44-9b3e-6f1d2b7c9a10"

// authTarget is the Target Volume.Target returns for an authenticated
// segment of cryptsetup luksFormat --integrity hmac-sha256 --sector-size 4096.
func authTarget() *luks2.Target {
	return &luks2.Target{
		Major: 7, Minor: 3,
		Offset: 16 << 20, Length: 2048 * 512,
		Cipher: "capi:authenc(hmac(sha256),xts(aes))-plain64", KeySize: 768,
		IVOffset: 0, SectorSize: 4096,
		Flags: []string{"integrity:32:aead"},
		Integrity: &luks2.IntegrityTarget{Type: "hmac(sha256)", TagSize: 32,
			Features: []string{"block_size:4096", "fix_padding"}},
	}
}

// TestActivateAuthenticatedStacksCryptOverIntegrity: the dm-integrity device
// <name>_dif maps the segment of the backing device and the dm-crypt target
// maps all of it from its start, as cryptsetup open stacks them.
func TestActivateAuthenticatedStacksCryptOverIntegrity(t *testing.T) {
	fake := newFakeDeviceMapper()
	fake.install(t)
	ring := &fakeKeyring{}
	ring.install(t)

	m, err := activateAuthenticated(context.Background(), "vault", testHeaderUUID, authTarget(), testKey(t, make([]byte, 96)))
	if err != nil {
		t.Fatalf("activateAuthenticated = %v", err)
	}
	if !reflect.DeepEqual(fake.created, []string{"vault_dif", "vault"}) {
		t.Fatalf("created %v, want the dm-integrity device first", fake.created)
	}
	wantSubUUID := "CRYPT-SUBDEV-0b8e6c0e8a4e4b449b3e6f1d2b7c9a10-vault_dif"
	if got := fake.targets["vault_dif"]; got != wantSubUUID {
		t.Errorf("dm-integrity UUID = %q, want %q", got, wantSubUUID)
	}
	if len(fake.loaded) != 2 {
		t.Fatalf("loaded %d tables, want 2", len(fake.loaded))
	}
	wantIntegrity := devmapper.IntegrityTable{Length: 2048 * 512, Device: "7:3", Offset: 16 << 20, TagSize: 32, Mode: "J",
		Features: []string{"block_size:4096", "fix_padding"}}
	if !reflect.DeepEqual(fake.loaded[0], wantIntegrity) {
		t.Errorf("dm-integrity table = %+v, want %+v", fake.loaded[0], wantIntegrity)
	}
	crypt, ok := fake.loaded[1].(devmapper.CryptTable)
	if !ok {
		t.Fatalf("second table is %T, want the crypt table", fake.loaded[1])
	}
	subDevNo := fake.devNos["vault_dif"]
	wantBackend := devNoString(subDevNo)
	if crypt.BackendDevice != wantBackend || crypt.BackendOffset != 0 || crypt.Length != 2048*512 ||
		crypt.Encryption != "capi:authenc(hmac(sha256),xts(aes))-plain64" || crypt.SectorSize != 4096 ||
		!reflect.DeepEqual(crypt.Flags, []string{"integrity:32:aead"}) || len(crypt.Key) != 0 ||
		!strings.HasPrefix(crypt.KeyID, ":96:logon:") {
		t.Errorf("crypt table = %+v, want authenc over %s from 0 keyed by a 96-byte keyring entry", crypt, wantBackend)
	}
	if m.Name != "vault" || m.UUID != mappingUUID(testHeaderUUID, "vault") {
		t.Errorf("mapping = %+v", m)
	}
	if len(fake.removed) != 0 {
		t.Errorf("a successful activation removed %v", fake.removed)
	}
}

func devNoString(devNo uint64) string {
	return strings.Join([]string{uitoa(unix.Major(devNo)), uitoa(unix.Minor(devNo))}, ":")
}

func uitoa(n uint32) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// TestActivateAuthenticatedRollsBackTheIntegrityDevice: a crypt target that
// fails to load leaves neither device behind.
func TestActivateAuthenticatedRollsBackTheIntegrityDevice(t *testing.T) {
	fake := newFakeDeviceMapper()
	fake.install(t)
	ring := &fakeKeyring{}
	ring.install(t)
	fake.onLoad = func(name, _ string, _ []devmapper.Table) {
		if name == "vault" {
			fake.loadErr = unix.EINVAL
		}
	}

	if _, err := activateAuthenticated(context.Background(), "vault", testHeaderUUID, authTarget(), testKey(t, make([]byte, 96))); err == nil {
		t.Fatal("activateAuthenticated succeeded with a crypt load failure")
	}
	if len(fake.targets) != 0 {
		t.Fatalf("devices left behind: %v (removed %v)", fake.targets, fake.removed)
	}
}

func TestActivateAuthenticatedRollsBackAnIntegrityLoadFailure(t *testing.T) {
	fake := newFakeDeviceMapper()
	fake.install(t)
	fake.loadErr = unix.EINVAL

	_, err := activateAuthenticated(context.Background(), "vault", testHeaderUUID, authTarget(), testKey(t, make([]byte, 96)))
	if err == nil || !strings.Contains(err.Error(), "dm-integrity") {
		t.Fatalf("activateAuthenticated = %v, want the dm-integrity load failure", err)
	}
	if len(fake.targets) != 0 || !reflect.DeepEqual(fake.created, []string{"vault_dif"}) {
		t.Fatalf("targets %v created %v: the crypt target must not be tried and the integrity device must go", fake.targets, fake.created)
	}
}

func TestActivateAuthenticatedRefusals(t *testing.T) {
	fake := newFakeDeviceMapper()
	fake.install(t)
	fake.targets["vault_dif"] = "CRYPT-SUBDEV-other"
	if _, err := activateAuthenticated(context.Background(), "vault", testHeaderUUID, authTarget(), testKey(t, make([]byte, 96))); !errors.Is(err, ErrActive) {
		t.Errorf("a taken _dif name: %v, want ErrActive", err)
	}

	long := strings.Repeat("a", MaxNameLength-1)
	if _, err := activateAuthenticated(context.Background(), long, testHeaderUUID, authTarget(), testKey(t, make([]byte, 96))); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Errorf("a name with no room for _dif: %v, want ErrInvalidArgument", err)
	}

	fake.createErr = unix.EBUSY
	delete(fake.targets, "vault_dif")
	if _, err := activateAuthenticated(context.Background(), "vault", testHeaderUUID, authTarget(), testKey(t, make([]byte, 96))); !errors.Is(err, ErrActive) {
		t.Errorf("losing the create race: %v, want ErrActive", err)
	}
	fake.createErr = unix.ENOMEM
	if _, err := activateAuthenticated(context.Background(), "vault", testHeaderUUID, authTarget(), testKey(t, make([]byte, 96))); err == nil {
		t.Error("a create failure succeeded")
	}
	fake.createErr = nil
	fake.infoErr = unix.EIO
	if _, err := activateAuthenticated(context.Background(), "vault", testHeaderUUID, authTarget(), testKey(t, make([]byte, 96))); !errors.Is(err, errs.ErrIO) {
		t.Errorf("an inspection failure: %v, want ErrIO", err)
	}
}

// TestDeactivateRemovesTheIntegrityDevice: closing an authenticated mapping
// removes its dm-integrity device after it, and only a subdevice.
func TestDeactivateRemovesTheIntegrityDevice(t *testing.T) {
	fake := newFakeDeviceMapper()
	fake.install(t)
	fake.targets["vault"] = mappingUUID(testHeaderUUID, "vault")
	fake.targets["vault_dif"] = subdeviceUUID(testHeaderUUID, "vault_dif")
	fake.targets["plain"] = mappingUUID(testHeaderUUID, "plain")
	fake.targets["plain_dif"] = "someone-else"

	if err := Deactivate(context.Background(), "vault"); err != nil {
		t.Fatalf("Deactivate = %v", err)
	}
	if !reflect.DeepEqual(fake.removed, []string{"vault", "vault_dif"}) {
		t.Fatalf("removed %v, want the crypt target then its dm-integrity device", fake.removed)
	}
	if err := Deactivate(context.Background(), "plain"); err != nil {
		t.Fatalf("Deactivate(plain) = %v", err)
	}
	if _, kept := fake.targets["plain_dif"]; !kept {
		t.Fatal("Deactivate removed a _dif device that is not a subdevice")
	}
}

func TestRemoveSubdeviceFailures(t *testing.T) {
	fake := newFakeDeviceMapper()
	fake.install(t)
	fake.targets["vault_dif"] = subdeviceUUID(testHeaderUUID, "vault_dif")
	fake.removeErr = unix.ENOMEM
	if err := removeSubdevice(context.Background(), "vault"); err == nil {
		t.Error("a remove failure was not reported")
	}
	if err := removeSubdevice(context.Background(), strings.Repeat("a", MaxNameLength)); err != nil {
		t.Errorf("a name with no _dif room: %v", err)
	}
	recordRetryWaits(t)
	fake.removeErr = unix.EBUSY
	if err := removeSubdevice(context.Background(), "vault"); !errors.Is(err, ErrBusy) {
		t.Errorf("a held subdevice: %v, want ErrBusy", err)
	}
}

func TestSubdeviceUUIDIsBounded(t *testing.T) {
	if got := subdeviceUUID(testHeaderUUID, strings.Repeat("n", 200)); len(got) != dmUUIDMaxLength {
		t.Errorf("len = %d, want %d", len(got), dmUUIDMaxLength)
	}
}
