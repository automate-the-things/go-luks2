// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package interop_test

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-luks2/test/internal/harness"
)

// activateRecordedAhead runs activate in another process with the mapping recorded first, then checks the live mapping against the record.
func activateRecordedAhead(t *testing.T, device, name string, activate func()) {
	t.Helper()
	if runSuite == nil {
		t.Fatalf("recording dm %q: TestMain did not register the suite in this process", name)
	}
	if err := runSuite.Ledger.ActivateRecordedAhead(runSuite.Remover, device, name, func() error {
		activate()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// run executes name with args and fails the test on a non-zero exit,
// returning combined output (moved here with fipsimport_test.go and
// sha1af_test.go in #274, when test/integration/pkg was removed).
func run(t *testing.T, name string, args ...string) string {
	t.Helper()

	out, err := exec.Command(name, args...).CombinedOutput() // #nosec G204 -- arguments are test constants
	if err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, out)
	}
	return string(out)
}

// lockWithRetry rides out the transient EBUSY udev's probe causes after a write to a mapped device.
func lockWithRetry(t *testing.T, volumeName string) {
	t.Helper()

	var err error
	for i := 0; i < 100; i++ {
		if err = Lock(volumeName); err == nil {
			return
		}
		if !strings.Contains(err.Error(), "busy") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("Lock failed: %v", err)
}

// createTestFile creates a test file with the given size (moved here in #274,
// when test/integration/pkg was removed).
func createTestFile(path string, sizeMB int) error {
	f, err := os.Create(path) // #nosec G304 -- path is a test fixture under t.TempDir()
	if err != nil {
		return err
	}
	defer f.Close()

	return f.Truncate(int64(sizeMB * 1024 * 1024))
}

// Interop tests check cryptsetup and systemd as the real peer, in both directions.

var runSuite *harness.Suite

// The shared harness helpers under the short names this package's tests use.
type (
	FormatOptions = harness.FormatOptions
	AddKeyOptions = harness.AddKeyOptions

	// activator lets the FIPS child run its path with a stand-in for
	// device-mapper (fipsChildRoleStandIn).
	activator = harness.Activator
)

var (
	// activateUnrecorded is Unlock without the ledger record. The FIPS child
	// runs this alone, and its parent records the mapping it left
	// (unlockInFIPSProcess).
	activateUnrecorded = harness.ActivateWithPassphrase

	Lock                      = harness.LockVolume
	IsUnlocked                = harness.MappingActive
	GetMappedDevicePath       = harness.MappingPath
	waitForNode               = harness.WaitForMapping
	releaseVolume             = harness.CloseVolume
	requireCryptsetupDeclared = harness.RequireCryptsetup

	Format              = harness.Format
	formatParamsForTest = harness.FormatParams
	changeKeyForTest    = harness.ChangeKey
	removeKeyForTest    = harness.RemoveKey
	killSlotForTest     = harness.KillSlot
	writeRawMetadata    = harness.WriteRawMetadata

	attachLoop     = harness.AttachLoop
	activationLoop = harness.CreateLoop
	deviceDigest   = harness.DeviceDigest
)

// Unlock activates device as name, recorded in the run ledger first.
func Unlock(device string, passphrase []byte, name string) error {
	return runSuite.UnlockVolume(device, passphrase, name)
}

func runVolume(t *testing.T, base string) string {
	t.Helper()
	return runSuite.RunVolume(t, base)
}

// AddKey is harness.AddKey without the keyslot info, which no test here reads.
func AddKey(device string, existing, newPassphrase []byte, opts *AddKeyOptions) error {
	_, err := harness.AddKey(device, existing, newPassphrase, opts)
	return err
}

// parallel marks t parallel and holds a locked-memory slot until the returned function is called, for this binary's own mlock budget.
var (
	parallelSlotsOnce sync.Once
	parallelSlots     chan struct{}
)

func parallelSlotCount() int {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil || lim.Cur == unix.RLIM_INFINITY {
		return max(runtime.GOMAXPROCS(0), 1)
	}
	const reserve, perTest = 8 << 20, 2 << 20
	if lim.Cur <= reserve+perTest {
		return 1
	}
	if n := int((lim.Cur - reserve) / perTest); n < runtime.GOMAXPROCS(0) {
		return max(n, 1)
	}
	return max(runtime.GOMAXPROCS(0), 1)
}

func parallel(t *testing.T) func() {
	t.Helper()
	t.Parallel()
	parallelSlotsOnce.Do(func() { parallelSlots = make(chan struct{}, parallelSlotCount()) })
	parallelSlots <- struct{}{}
	var once sync.Once
	return func() { once.Do(func() { <-parallelSlots }) }
}

func TestMain(m *testing.M) {
	// The matrix states one cryptsetup release; another one measures
	// something else.
	if err := harness.RequireCryptsetupVersion(); err != nil {
		os.Stderr.WriteString("interop suite: " + err.Error() + "\n")
		os.Exit(1)
	}
	suite, err := harness.BeginSuite(os.Stderr)
	if err != nil {
		os.Stderr.WriteString("integration suite: " + err.Error() + "\n")
		os.Exit(1)
	}
	runSuite = suite
	os.Exit(suite.Finish(m.Run(), os.Stderr))
}
