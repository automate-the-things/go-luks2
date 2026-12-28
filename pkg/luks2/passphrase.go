// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-luks2/internal/secret"
)

// ValidatePassphrase judges pass against this package's passphrase policy
// (MinPassphraseLength..MaxPassphraseLength, in bytes) -- the same bounds
// AddKeyslot, ChangeKeyslot and Enroll enforce on a new credential. pass is the caller's enclave and stays the caller's:
// this only ever borrows it, for exactly the length check, and never copies
// it to a plain []byte or string that outlives the call.
//
// Every failure is an *Error stamped with this operation: a length
// outside the policy is of kind ErrInvalidCredential, a nil or destroyed
// enclave of kind ErrProtectedMemory, and one that is not locked memory of kind
// ErrNotLockedMemory.
func ValidatePassphrase(pass enclave.ByteAccess) error {
	const op = "ValidatePassphrase"
	return errAt(op, "", secret.Borrow(op, pass, validatePassphraseBytes))
}
