package reencryptlive

import "errors"

// ErrNoDriver is returned by Open when no driver is registered: pkg/dmcrypt,
// which drives the live mapping, is not linked into the program.
var ErrNoDriver = errors.New("luks2: online reencryption needs pkg/dmcrypt, which drives the live mapping")
