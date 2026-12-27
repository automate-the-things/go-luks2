// Copyright (c) 2026 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

// Package gomod reads the module and go lines of a go.mod for the commands
// under test/tools.
package gomod

import "strings"

// Parse returns the module path and the go version a go.mod declares, each ""
// when its line is absent. Comments are ignored.
func Parse(data []byte) (module, goVersion string) {
	for _, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "//")
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		switch fields[0] {
		case "module":
			module = strings.Trim(fields[1], `"`)
		case "go":
			goVersion = fields[1]
		}
	}
	return module, goVersion
}
