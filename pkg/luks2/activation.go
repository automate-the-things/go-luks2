// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"context"

	"github.com/jeremyhahn/go-luks2/internal/device"
	"github.com/jeremyhahn/go-luks2/internal/errs"
)

// withTarget computes the volume's target as Target does and runs install
// with it and the header's UUID, holding the volume's shared lock from
// reading the header until install returns. pkg/dmcrypt's Activate installs
// its table inside install. An online rotation holds the lock exclusively
// for its whole run and checks the mapping's holders under it, so an
// activation through withTarget either installs its table before that
// check, which then refuses the second holder, or reads its target after
// the rotation has ended. install's error is returned as it is. It is
// reached through Target with a context from reencryptlive.WithInstall.
func (v *Volume) withTarget(ctx context.Context, key *Key, install func(headerUUID string, t *Target) error) error {
	v.mu.RLock()
	defer v.mu.RUnlock()
	const op = "Volume.Target"
	if err := v.checkOpen(op); err != nil {
		return err
	}
	if install == nil {
		return errAt(op, v.path, &errs.Error{Kind: ErrInvalidArgument, Detail: "install is required"})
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
