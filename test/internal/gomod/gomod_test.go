// Copyright (c) 2026 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package gomod

import "testing"

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		name, data, module, goVersion string
	}{
		{"both lines", "module example.com/a\n\ngo 1.27.4\n", "example.com/a", "1.27.4"},
		{"quoted module path", "module \"example.com/a\"\n", "example.com/a", ""},
		{"comments", "// module example.com/no\nmodule example.com/a // why\ngo 1.27 // floor\n", "example.com/a", "1.27"},
		{"no module line", "go 1.27\n\nrequire (\n\texample.com/b v1.0.0\n)\n", "", "1.27"},
		{"empty", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			module, goVersion := Parse([]byte(tc.data))
			if module != tc.module || goVersion != tc.goVersion {
				t.Errorf("Parse = %q, %q; want %q, %q", module, goVersion, tc.module, tc.goVersion)
			}
		})
	}
}
