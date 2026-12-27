// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package harness

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/dmcrypt"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

const (
	releaseTimeout = 10 * time.Second
	mappingPoll    = 100 * time.Millisecond
	mappingWait    = 5 * time.Second
)

// Activator is dmcrypt.Activate's shape, so a caller can put a recorded
// activation or a stand-in for device-mapper in its place.
type Activator func(context.Context, *luks2.Volume, *luks2.Key, string) (*dmcrypt.Mapping, error)

// ActivateWithPassphrase opens device, unlocks it with passphrase and calls
// activate. It records nothing: activate does, or a parent process has.
func ActivateWithPassphrase(ctx context.Context, device string, passphrase []byte, name string, activate Activator) (*dmcrypt.Mapping, error) {
	var mapping *dmcrypt.Mapping
	err := withVolume(ctx, device, func(v *luks2.Volume) error {
		key, err := unlockKeyslot(ctx, v, anyKeyslot, passphrase)
		if err != nil {
			return err
		}
		defer key.Destroy()
		mapping, err = activate(ctx, v, key, name)
		return err
	})
	return mapping, err
}

// RunVolume returns base scoped to this run. A nil suite fails the test.
func (s *Suite) RunVolume(t *testing.T, base string) string {
	t.Helper()
	if s == nil {
		t.Fatalf("runVolume(%q): TestMain did not register the suite, so this name would be "+
			"host-global and could collide with a concurrent run.", base)
	}
	name, err := s.VolumeName(base)
	if err != nil {
		t.Fatalf("runVolume(%q): %v", base, err)
	}
	return name
}

// ActivateRecorded is dmcrypt.Activate with the mapping in the run ledger
// before it is created, so a run that dies at any point after leaves an entry a
// later run's reaper can remove. A record failure refuses the activation. A live
// mapping that does not carry its recorded identity, or whose identity cannot be
// read, is removed here, because the reaper might leave it. That removal is best
// effort: its own error is dropped. The mapping is then returned together with
// the error and must not be used.
func (s *Suite) ActivateRecorded(ctx context.Context, v *luks2.Volume, key *luks2.Key, name string) (*dmcrypt.Mapping, error) {
	var mapping *dmcrypt.Mapping
	err := s.Ledger.ActivateRecordedAhead(s.Remover, v.Path(), name, func() error {
		var err error
		mapping, err = dmcrypt.Activate(ctx, v, key, name)
		return err
	})
	if err != nil && mapping != nil {
		_ = dmcrypt.Deactivate(ctx, name)
	}
	return mapping, err
}

// UnlockVolume unlocks device with passphrase and activates it as name through
// ActivateRecorded. A nil suite is refused.
func (s *Suite) UnlockVolume(device string, passphrase []byte, name string) error {
	if s == nil {
		return fmt.Errorf("recording dm %q: TestMain did not register the suite in this process", name)
	}
	_, err := ActivateWithPassphrase(context.Background(), device, passphrase, name, s.ActivateRecorded)
	return err
}

// LockVolume removes the mapping name.
func LockVolume(name string) error {
	return dmcrypt.Deactivate(context.Background(), name)
}

// MappingActive reports whether pkg/dmcrypt finds the mapping name. Any lookup
// error counts as not active; use MappingConfirmedGone to prove absence.
func MappingActive(name string) bool {
	_, err := MappingPath(name)
	return err == nil
}

// MappingPath resolves the mapping name to its device-mapper path.
func MappingPath(name string) (string, error) {
	m, err := dmcrypt.Lookup(context.Background(), name)
	if err != nil {
		return "", err
	}
	return m.Path(), nil
}

// WaitForMapping returns the path of the mapping name once it is active. It
// fails the test if that takes longer than mappingWait.
func WaitForMapping(t *testing.T, name string) string {
	t.Helper()
	for deadline := time.Now().Add(mappingWait); time.Now().Before(deadline); time.Sleep(mappingPoll) {
		if path, err := MappingPath(name); err == nil {
			return path
		}
	}
	t.Fatalf("the mapping %s never appeared", name)
	return ""
}

// CloseVolume is ReleaseMapping through LockVolume.
func CloseVolume(t *testing.T, name string) {
	t.Helper()
	ReleaseMapping(t, name, func() error { return LockVolume(name) })
}

// ReleaseMapping retries lock until dmsetup confirms the mapping name is gone,
// and marks the test failed if it remains after releaseTimeout.
func ReleaseMapping(t *testing.T, name string, lock func() error) {
	t.Helper()
	var last error
	deadline := time.Now().Add(releaseTimeout)
	for {
		if err := lock(); err != nil && !errors.Is(err, dmcrypt.ErrNotActive) {
			last = err
		}
		if MappingConfirmedGone(name) {
			return
		}
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(mappingPoll)
	}
	t.Errorf("device-mapper mapping %q is STILL PRESENT after %s, so this run "+
		"is leaving it on the host for the next job, which will refuse to "+
		"start. Last error from Lock: %v", name, releaseTimeout, last)
}

// MappingConfirmedGone reports whether dmsetup confirms the mapping absent; unknown counts as present.
func MappingConfirmedGone(name string) bool {
	out, err := exec.Command("dmsetup", "info", name).CombinedOutput() // #nosec G204 -- fixed argv; name is a test's own mapping
	return err != nil && strings.Contains(strings.ToLower(string(out)), "device does not exist")
}
