package dmcrypt

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	devmapper "github.com/anatol/devmapper.go"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

func unformattedTarget() *luks2.Target {
	target := authTarget()
	target.Integrity.Unformatted = true
	return target
}

// TestFormatSubdeviceLoadsTheFormatTableAndRemovesIt: the kernel formats the
// zeroed superblock when the 8-sector table cryptsetup uses is loaded, and
// the device goes again.
func TestFormatSubdeviceLoadsTheFormatTableAndRemovesIt(t *testing.T) {
	fake := newFakeDeviceMapper()
	fake.install(t)

	if err := formatSubdevice(context.Background(), "vault", testHeaderUUID, unformattedTarget()); err != nil {
		t.Fatalf("formatSubdevice = %v", err)
	}
	want := devmapper.IntegrityTable{Length: 8 * 512, Device: "7:3", Offset: 16 << 20, TagSize: 32, Mode: "J",
		Features: []string{"block_size:4096", "fix_padding"}}
	if len(fake.loaded) != 1 || !reflect.DeepEqual(fake.loaded[0], want) {
		t.Fatalf("loaded %+v, want only the format table %+v", fake.loaded, want)
	}
	if !reflect.DeepEqual(fake.created, []string{"vault_dif"}) || !reflect.DeepEqual(fake.removed, []string{"vault_dif"}) {
		t.Fatalf("created %v removed %v, want vault_dif created and removed", fake.created, fake.removed)
	}
	if len(fake.targets) != 0 {
		t.Fatalf("left %v behind", fake.targets)
	}
}

func TestFormatSubdeviceRollsBackALoadFailure(t *testing.T) {
	fake := newFakeDeviceMapper()
	fake.install(t)
	fake.loadErr = unix.EINVAL

	err := formatSubdevice(context.Background(), "vault", testHeaderUUID, unformattedTarget())
	if err == nil || !strings.Contains(err.Error(), "dm-integrity") {
		t.Fatalf("formatSubdevice = %v, want the dm-integrity load failure", err)
	}
	if len(fake.targets) != 0 {
		t.Fatalf("left %v behind", fake.targets)
	}
}

func TestFormatSubdeviceRefusesANameWithNoRoomForTheSuffix(t *testing.T) {
	fake := newFakeDeviceMapper()
	fake.install(t)
	err := formatSubdevice(context.Background(), strings.Repeat("n", 127), testHeaderUUID, unformattedTarget())
	if !errors.Is(err, errs.ErrInvalidArgument) || len(fake.created) != 0 {
		t.Fatalf("formatSubdevice = %v (created %v), want ErrInvalidArgument before any create", err, fake.created)
	}
}

// TestActivateRefusesAnUnformattedLayer: dm-integrity over a zeroed
// superblock would format it under an activation, so Activate refuses and
// names FormatIntegrity.
func TestActivateRefusesAnUnformattedLayer(t *testing.T) {
	fake := newFakeDeviceMapper()
	fake.install(t)
	_, err := activateAuthenticated(context.Background(), "vault", testHeaderUUID, unformattedTarget(), testKey(t, make([]byte, 96)))
	if !errors.Is(err, errs.ErrInvalidArgument) || !strings.Contains(err.Error(), "FormatIntegrity") || len(fake.created) != 0 {
		t.Fatalf("activateAuthenticated = %v (created %v), want ErrInvalidArgument naming FormatIntegrity", err, fake.created)
	}
}

func TestFormatIntegrityRefusesMissingArguments(t *testing.T) {
	for name, call := range map[string]func() error{
		"nil volume": func() error {
			return FormatIntegrity(context.Background(), nil, testKey(t, make([]byte, 96)), "vault", FormatIntegrityOptions{})
		},
		"nil key": func() error {
			return FormatIntegrity(context.Background(), &luks2.Volume{}, nil, "vault", FormatIntegrityOptions{})
		},
	} {
		if err := call(); !errors.Is(err, errs.ErrInvalidArgument) {
			t.Errorf("%s: %v, want ErrInvalidArgument", name, err)
		}
	}
	if err := FormatIntegrity(context.Background(), nil, nil, "a/b", FormatIntegrityOptions{}); err == nil || !strings.Contains(err.Error(), "mapping name") {
		t.Errorf("bad name: %v, want the name refusal", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := FormatIntegrity(ctx, nil, nil, "vault", FormatIntegrityOptions{}); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
}

func TestZeroDeviceWritesZerosOverTheWholeDevice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dev")
	junk := bytes.Repeat([]byte{0xa5}, 3<<20+123)
	if err := os.WriteFile(path, junk, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := zeroDevice(context.Background(), path); err != nil {
		t.Fatalf("zeroDevice = %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, make([]byte, len(junk))) {
		t.Fatal("zeroDevice left non-zero bytes or changed the size")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := zeroDevice(ctx, path); !errors.Is(err, context.Canceled) {
		t.Errorf("zeroDevice on a canceled context = %v", err)
	}
	if err := zeroDevice(context.Background(), filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("zeroDevice of a missing path succeeded")
	}
}
