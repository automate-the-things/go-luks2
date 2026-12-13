// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"context"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/internal/integrity"
	"github.com/jeremyhahn/go-luks2/internal/volkey"
)

// formatIntegrityData formats the data area of a volume whose header was
// just written with an authenticated segment, as cryptsetup's luksFormat
// does after the header: INTEGRITY_format (lib/integrity/integrity.c) lets
// dm-integrity write its superblock, and the crypt_wipe_device pass
// (lib/setup.c) writes zeros through the stacked mapping so every sector
// carries a valid tag. Without that pass a read of any sector never written
// fails its tag check.
//
// The work is pkg/dmcrypt's, reached through integrity.FormatData because
// pkg/dmcrypt imports this package. It takes ownership of vk and destroys it.
//
// A failure leaves the header in place, as cryptsetup does: the volume is
// formatted but its data area is not, and formatting it again redoes both.
func (v *Volume) formatIntegrityData(ctx context.Context, vk enclave.ByteAccess) error {
	key := volkey.New(vk, -1)
	defer key.Destroy()
	return integrity.FormatData(ctx, v, key)
}
