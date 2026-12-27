// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package harness

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// auditedTrees are the sources the audit reads. A file is named by its path
// below dir, after prefix, so the integration suite's own loop/ directory and
// pkg/loop stay distinct.
var auditedTrees = []struct{ dir, prefix, suffix string }{
	{"../../integration", "", ".go"},
	{".", "harness/", ".go"},
	{"../../../pkg", "pkg/", "_test.go"},
}

// activateUnrecordedAllowed names the functions that may reach dmcrypt.Activate
// outside a Ledger.ActivateRecordedAhead, and why that leaves nothing
// unrecorded. Keyed by file (as
// auditedTrees names it) and function.
var activateUnrecordedAllowed = map[string]string{
	"interop/fipsimport_test.go:runFIPSChild": "runs in the FIPS child, a process with no suite; " +
		"the parent records the mapping before starting it (unlockInFIPSProcessObserved)",
	"dmcrypt/activation_test.go:TestMappingNameTraversalIsRefusedOnTheRealKernel": "Activate(nil, nil, name) " +
		"is refused on the name before any device-mapper call",
}

// attachUnrecordedAllowed names the functions that may reach loop.Attach or
// run losetup --find, and why a killed run leaves no unrecorded device. Keyed
// like activateUnrecordedAllowed.
var attachUnrecordedAllowed = map[string]string{
	"harness/rawheader.go:SetupLoopDevice": "refuses a file outside the recorded run root before it attaches",
	"harness/system_integration_test.go:attachRecordedLoop": "records the backing file in its ledger before " +
		"it attaches",
	"pkg/luks2/pinnedfixtures_test.go:formattedLoop": "pkg/luks2 cannot import this package; " +
		"the device carries the autoclear flag, so the kernel releases it when the process ends",
}

// auditWriteAhead reports every loop device or dm mapping creation in src that is not recorded first: losetup -f, loop.Attach outside its tests, or unrecorded dmcrypt.Activate. It also returns the allowances src used.
func auditWriteAhead(t *testing.T, rel, src string) (findings, used []string) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, src, 0)
	if err != nil {
		t.Fatalf("parsing %s: %v", rel, err)
	}

	names, dotImports := auditedImports(t, file)
	for _, spec := range dotImports {
		findings = append(findings, fmt.Sprintf("%s: dot import of %s hides its calls from this audit; "+
			"import it by name", fset.Position(spec.Pos()), spec.Path.Value))
	}

	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		at := fset.Position(n.Pos())

		switch n := n.(type) {
		case *ast.CallExpr:
			if isLosetupFind(n) {
				if key := rel + ":" + enclosingFunc(stack); attachUnrecordedAllowed[key] != "" {
					used = append(used, key)
					return true
				}
				findings = append(findings, fmt.Sprintf("%s: `losetup --find` attaches a loop device the ledger "+
					"may not cover; use harness.SetupLoopDevice, which refuses a file outside the recorded run root", at))
			}
		case *ast.SelectorExpr:
			x, ok := n.X.(*ast.Ident)
			if !ok {
				return true
			}
			fn := enclosingFunc(stack)
			key := rel + ":" + fn
			switch names[x.Name] + "." + n.Sel.Name {
			case "loop.Attach":
				if strings.HasPrefix(rel, "loop/") {
					return true
				}
				if _, ok := attachUnrecordedAllowed[key]; ok {
					used = append(used, key)
					return true
				}
				findings = append(findings, fmt.Sprintf("%s: loop.Attach in %s bypasses harness.SetupLoopDevice's "+
					"check that the backing file is below the recorded run root", at, fn))
			case "dmcrypt.Activate":
				if insideActivateRecordedAhead(stack) {
					return true
				}
				if _, ok := activateUnrecordedAllowed[key]; ok {
					used = append(used, key)
					return true
				}
				findings = append(findings, fmt.Sprintf("%s: dmcrypt.Activate in %s is not inside "+
					"Ledger.ActivateRecordedAhead; a run killed before it is recorded leaves a mapping the "+
					"next run's reaper refuses on", at, fn))
			}
		}
		return true
	})
	return findings, used
}

// auditedImports maps each name file gives pkg/loop or pkg/dmcrypt to "loop"
// or "dmcrypt", and returns the dot imports of either.
func auditedImports(t *testing.T, file *ast.File) (names map[string]string, dotImports []*ast.ImportSpec) {
	t.Helper()
	names = map[string]string{}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatalf("import path %s: %v", spec.Path.Value, err)
		}
		for _, pkg := range []string{"loop", "dmcrypt"} {
			switch {
			case !strings.HasSuffix(path, "/pkg/"+pkg):
			case spec.Name == nil:
				names[pkg] = pkg
			case spec.Name.Name == ".":
				dotImports = append(dotImports, spec)
			default:
				names[spec.Name.Name] = pkg
			}
		}
	}
	return names, dotImports
}

// enclosingFunc names the function declaration stack is in, or "" outside one.
func enclosingFunc(stack []ast.Node) string {
	for _, n := range stack {
		if decl, ok := n.(*ast.FuncDecl); ok {
			return decl.Name.Name
		}
	}
	return ""
}

func selectorName(sel *ast.SelectorExpr) string {
	x, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	return x.Name + "." + sel.Sel.Name
}

// isLosetupFind reports an exec.Command or exec.CommandContext that runs
// losetup with -f or --find.
func isLosetupFind(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || (selectorName(sel) != "exec.Command" && selectorName(sel) != "exec.CommandContext") {
		return false
	}
	losetup := false
	for _, arg := range call.Args {
		lit, ok := arg.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			continue
		}
		v, err := strconv.Unquote(lit.Value)
		if err != nil {
			continue
		}
		switch {
		case v == "losetup":
			losetup = true
		case losetup && (v == "-f" || v == "--find"):
			return true
		}
	}
	return false
}

// insideActivateRecordedAhead reports whether the innermost function literal
// on stack is an argument of a call to ActivateRecordedAhead.
func insideActivateRecordedAhead(stack []ast.Node) bool {
	for i := len(stack) - 1; i > 0; i-- {
		lit, ok := stack[i].(*ast.FuncLit)
		if !ok {
			continue
		}
		call, ok := stack[i-1].(*ast.CallExpr)
		if !ok {
			return false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "ActivateRecordedAhead" {
			return false
		}
		for _, arg := range call.Args {
			if arg == lit {
				return true
			}
		}
		return false
	}
	return false
}

// TestEveryLoopDeviceAndMappingIsRecordedFirst holds the tests to docs/volumes/engineering.md: every loop device and mapping is in the ledger before it exists, or is a named exception.
func TestEveryLoopDeviceAndMappingIsRecordedFirst(t *testing.T) {
	used := map[string]bool{}
	for _, tree := range auditedTrees {
		audited := 0
		err := filepath.WalkDir(tree.dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, tree.suffix) {
				return err
			}
			src, err := os.ReadFile(path) // #nosec G304 -- this repository's own test source
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(tree.dir, path)
			if err != nil {
				return err
			}
			audited++
			findings, allowed := auditWriteAhead(t, tree.prefix+filepath.ToSlash(rel), string(src))
			for _, f := range findings {
				t.Error(f)
			}
			for _, key := range allowed {
				used[key] = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walking %s: %v", tree.dir, err)
		}
		if audited == 0 {
			t.Errorf("found no %s source under %s -- a gate that examined nothing is not a gate", tree.suffix, tree.dir)
		}
	}
	for _, allowances := range []map[string]string{activateUnrecordedAllowed, attachUnrecordedAllowed} {
		for key := range allowances {
			if !used[key] {
				t.Errorf("the exception for %s matches nothing; remove it", key)
			}
		}
	}
}

func TestTheWriteAheadAuditCatchesWhatItCovers(t *testing.T) {
	const (
		imports = "import (\n\t\"os/exec\"\n\n" +
			"\t\"github.com/jeremyhahn/go-luks2/pkg/dmcrypt\"\n" +
			"\t\"github.com/jeremyhahn/go-luks2/pkg/loop\"\n)\n\n"
		aliased = "import (\n" +
			"\tdm \"github.com/jeremyhahn/go-luks2/pkg/dmcrypt\"\n" +
			"\tlooppkg \"github.com/jeremyhahn/go-luks2/pkg/loop\"\n)\n\n"
	)
	for name, tc := range map[string]struct {
		rel, body string
		findings  int
	}{
		"losetup -f": {"cli/x_test.go",
			`exec.Command("losetup", "-f", "--show", image)`, 1},
		"losetup --find under a context": {"cli/x_test.go",
			`exec.CommandContext(ctx, "losetup", "--find", image)`, 1},
		"losetup --find in another harness file": {"harness/x_test.go",
			`exec.Command("losetup", "--find", image)`, 1},
		"losetup -j is a query": {"cli/x_test.go",
			`exec.Command("losetup", "-j", image)`, 0},
		"loop.Attach outside the loop package": {"wipe/x_test.go",
			`loop.Attach(ctx, image)`, 1},
		"loop.Attach in the loop package's own tests": {"loop/x_test.go",
			`loop.Attach(ctx, image)`, 0},
		"Activate, then a record": {"device/x_test.go",
			`m, _ := dmcrypt.Activate(ctx, v, key, name); _ = l.Record(k, name, m.UUID)`, 1},
		"Activate passed as a value": {"interop/x_test.go",
			`activateUnrecorded(ctx, dev, pass, name, dmcrypt.Activate)`, 1},
		"Activate inside ActivateRecordedAhead": {"device/x_test.go",
			`l.ActivateRecordedAhead(rm, dev, name, func() error { _, err := dmcrypt.Activate(ctx, v, key, name); return err })`, 0},
		"Activate in a literal nested inside one": {"device/x_test.go",
			`l.ActivateRecordedAhead(rm, dev, name, func() error { go func() { dmcrypt.Activate(ctx, v, key, name) }(); return nil })`, 1},
		"Activate in a literal handed to something else": {"device/x_test.go",
			`run(func() { dmcrypt.Activate(ctx, v, key, name) })`, 1},
		"loop.Attach in pkg/loop's tests": {"pkg/loop/x_test.go",
			`loop.Attach(ctx, image)`, 1},
		"loop.Attach in another pkg/ file": {"pkg/wipe/x_test.go",
			`loop.Attach(ctx, image)`, 1},
	} {
		t.Run(name, func(t *testing.T) {
			src := "package x\n\n" + imports + "func f() {\n\t" + tc.body + "\n}\n"
			if got, _ := auditWriteAhead(t, tc.rel, src); len(got) != tc.findings {
				t.Errorf("findings %q, want %d", got, tc.findings)
			}
		})
	}

	const (
		fipsChild  = "package x\n\n" + imports + "func runFIPSChild() { activate = dmcrypt.Activate }\n"
		loopHelper = "package x\n\n" + aliased + "func formattedLoop() { looppkg.Attach(ctx, image) }\n"
	)
	for name, tc := range map[string]struct {
		rel, src       string
		findings, used int
	}{
		"an allowed Activate":                 {"interop/fipsimport_test.go", fipsChild, 0, 1},
		"an allowed Activate in another file": {"interop/other_test.go", fipsChild, 1, 0},
		"an allowed losetup --find": {"harness/system_integration_test.go",
			"package x\n\n" + imports + "func attachRecordedLoop() { exec.Command(\"losetup\", \"--find\", image) }\n", 0, 1},
		"an allowed Attach":                 {"pkg/luks2/pinnedfixtures_test.go", loopHelper, 0, 1},
		"an allowed Attach in another file": {"pkg/luks2/other_test.go", loopHelper, 1, 0},
		"another function in the allowed file": {"pkg/luks2/pinnedfixtures_test.go",
			"package x\n\n" + aliased + "func other() { looppkg.Attach(ctx, image) }\n", 1, 0},
		"a variable after the allowed function": {"pkg/luks2/pinnedfixtures_test.go",
			loopHelper + "\nvar attach = looppkg.Attach\n", 1, 1},
		"an aliased Attach": {"wipe/x_test.go",
			"package x\n\n" + aliased + "func f() { looppkg.Attach(ctx, image) }\n", 1, 0},
		"an aliased Activate": {"device/x_test.go",
			"package x\n\n" + aliased + "func f() { dm.Activate(ctx, v, key, name) }\n", 1, 0},
		"a dot import of pkg/loop": {"wipe/x_test.go",
			"package x\n\nimport . \"github.com/jeremyhahn/go-luks2/pkg/loop\"\n", 1, 0},
		"a dot import of pkg/dmcrypt": {"wipe/x_test.go",
			"package x\n\nimport . \"github.com/jeremyhahn/go-luks2/pkg/dmcrypt\"\n", 1, 0},
		"another package named loop": {"wipe/x_test.go",
			"package x\n\nimport \"example.com/loop\"\n\nfunc f() { loop.Attach(ctx, image) }\n", 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			got, used := auditWriteAhead(t, tc.rel, tc.src)
			if len(got) != tc.findings || len(used) != tc.used {
				t.Errorf("findings %q and allowances %q, want %d and %d", got, used, tc.findings, tc.used)
			}
		})
	}
}
