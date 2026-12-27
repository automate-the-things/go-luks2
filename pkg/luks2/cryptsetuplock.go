// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import "github.com/jeremyhahn/go-luks2/internal/device"

// cryptsetupLockDir is cryptsetup's default locking directory; a variable only for tests.
var cryptsetupLockDir = device.DefaultCryptsetupLockDir
