// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package errs

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// sentinelPrefix is the prefix every sentinel of the package in dir carries:
// a public package's own name, "cli: " for the command line, and the
// module-wide "luks2: " for every other internal package.
func sentinelPrefix(dir, pkg string) string {
	if strings.HasPrefix(filepath.ToSlash(dir), "../../pkg/") || pkg == "cli" {
		return pkg + ": "
	}
	return "luks2: "
}

// unprefixedSentinels returns the package-level errors.New calls of f whose
// text is not a literal starting with prefix, and how many calls it saw.
func unprefixedSentinels(f *ast.File, prefix string) (bad []*ast.CallExpr, seen int) {
	for _, d := range f.Decls {
		gen, ok := d.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		ast.Inspect(gen, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 1 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "New" {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "errors" {
				return true
			}
			seen++
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok {
				bad = append(bad, call)
				return true
			}
			if text, err := strconv.Unquote(lit.Value); err != nil || !strings.HasPrefix(text, prefix) {
				bad = append(bad, call)
			}
			return true
		})
	}
	return bad, seen
}

// TestEverySentinelCarriesItsPackagePrefix parses the source of pkg/ and
// internal/, whatever the build tags, so a new sentinel cannot dodge the rule.
func TestEverySentinelCarriesItsPackagePrefix(t *testing.T) {
	for _, root := range []string{"../../pkg", "../../internal"} {
		total := 0
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			prefix := sentinelPrefix(filepath.Dir(path), f.Name.Name)
			bad, seen := unprefixedSentinels(f, prefix)
			total += seen
			for _, call := range bad {
				t.Errorf("%s: the sentinel's text does not start with %q", fset.Position(call.Pos()), prefix)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if total == 0 {
			t.Errorf("no sentinel found under %s", root)
		}
	}
}

func TestUnprefixedSentinelsAreFound(t *testing.T) {
	const src = `package x
import "errors"
const text = "x: constant"
var ErrGood = errors.New("x: good")
var (
	ErrBare  = errors.New("bare")
	ErrUpper = errors.New("X: upper")
	ErrConst = errors.New(text)
)
func f() error { return errors.New("not a sentinel") }
`
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	if bad, seen := unprefixedSentinels(f, "x: "); len(bad) != 3 || seen != 4 {
		t.Errorf("got %d unprefixed of %d sentinels, want 3 of 4", len(bad), seen)
	}
}

// TestErrorNamesThePackageOnceAcrossItsCause: a cause that is classified
// itself does not repeat the prefix, and stays reachable.
func TestErrorNamesThePackageOnceAcrossItsCause(t *testing.T) {
	outer := errors.New("luks2: outer")
	inner := errors.New("luks2: inner")
	own := errors.New("filesystem: own")
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"sentinel cause", &Error{Kind: outer, Err: inner}, "luks2: outer: inner"},
		{"classified cause", &Error{Kind: outer, Detail: "a", Err: &Error{Kind: inner, Detail: "b"}}, "luks2: outer: a: inner: b"},
		{"boundary", At("luks2", "Open", "/dev/x", &Error{Kind: outer, Err: &Error{Kind: inner}}), "luks2: Open /dev/x: outer: inner"},
		{"module-wide cause at another boundary", At("filesystem", "Mount", "/dev/x", &Error{Kind: own, Err: inner}), "filesystem: Mount /dev/x: own: inner"},
		{"own cause", At("filesystem", "Mount", "/dev/x", &Error{Kind: inner, Err: own}), "filesystem: Mount /dev/x: inner: own"},
		{"unclassified wrapper keeps the prefix", &Error{Detail: "a", Err: inner}, "a: luks2: inner"},
	} {
		if got := tc.err.Error(); got != tc.want {
			t.Errorf("%s: Error() = %q, want %q", tc.name, got, tc.want)
		}
		if !errors.Is(tc.err, inner) {
			t.Errorf("%s: the inner sentinel is not reachable", tc.name)
		}
	}
}
