// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"context"

	"github.com/jeremyhahn/go-luks2/internal/device"
	"github.com/jeremyhahn/go-luks2/internal/reencryptlive"
)

// activationHold is the type pkg/dmcrypt reads the hold back as, through
// reencryptlive.ActivationAs.
type activationHold = func(ctx context.Context, v *Volume, key *Key, install func(headerUUID string, t *Target) error) error

func init() {
	reencryptlive.SetActivation(activationHold(holdForActivation))
}

// holdForActivation runs install with the volume's header UUID and target,
// holding v's device lock shared from reading the header until install
// returns. An online rotation holds that lock exclusively for its whole run
// and checks the mapping's holders under it, so an activation either
// installs its table before the rotation's holder check, which then sees
// it, or reads its target after the rotation has ended.
func holdForActivation(ctx context.Context, v *Volume, key *Key, install func(headerUUID string, t *Target) error) error {
	v.mu.RLock()
	defer v.mu.RUnlock()
	const op = "Volume.Target"
	if err := v.checkOpen(op); err != nil {
		return err
	}
	locked, err := v.lockFor(ctx, device.LockShared)
	if err != nil {
		return errAt(op, v.path, err)
	}
	defer func() { _ = locked.Unlock() }()
	cur, err := readCurrentHeader(locked.File())
	if err != nil {
		return errAt(op, v.path, err)
	}
	t, err := v.target(ctx, key)
	if err != nil {
		return err
	}
	return install(trimmedField(cur.Header.UUID[:]), t)
}
