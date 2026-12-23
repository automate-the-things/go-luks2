// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

// The describer records what an exported name stands for: the signature of
// a function, the type and tag of a field, the value of a constant, and the
// members of a type that an exported alias makes public.
//
// It works on the syntax tree with go/constant, not with go/types: Dump
// reads every file of a package whatever its build constraints, and two
// files for different platforms may declare the same name, which go/types
// refuses to check as one package. Constants are evaluated here instead,
// following references into the module, the standard library and iota.
// An exported declaration it cannot describe is an error, never a silent
// gap in the listing.
//
// Types render the way go/types writes them without a qualifier: a type of
// the dumped package by its bare name, any other by its import path
// ("time.Duration", "github.com/x/y/internal/z.T"), so renaming an import
// changes no line. Parameter names are left out; type parameter names are
// kept as written.

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/build"
	"go/constant"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// predeclared names the predeclared types, which are never qualified.
var predeclared = map[string]bool{
	"any": true, "bool": true, "byte": true, "comparable": true, "complex64": true, "complex128": true,
	"error": true, "float32": true, "float64": true, "int": true, "int8": true, "int16": true,
	"int32": true, "int64": true, "rune": true, "string": true, "uint": true, "uint8": true,
	"uint16": true, "uint32": true, "uint64": true, "uintptr": true,
}

// loader parses packages on demand: the dumped one, packages of its module
// an alias or a constant refers to, and standard library packages.
type loader struct {
	fset    *token.FileSet
	modRoot string
	modPath string
	goroot  string
	byDir   map[string]*pkgInfo
	names   map[string]string
}

type pkgInfo struct {
	path    string
	root    bool
	name    string
	files   []*srcFile
	types   map[string][]typeDecl
	funcs   map[string][]funcDecl
	methods map[string][]funcDecl
	consts  map[string][]*constDecl
	vars    map[string][]*varDecl
}

type srcFile struct {
	base  string
	ast   *ast.File
	pkg   *pkgInfo
	match bool // the file builds on the platform the tool runs on
}

type typeDecl struct {
	spec *ast.TypeSpec
	file *srcFile
}

type funcDecl struct {
	decl *ast.FuncDecl
	file *srcFile
}

type constDecl struct {
	name  string
	typ   ast.Expr
	value ast.Expr
	iota  int
	file  *srcFile
	busy  bool
	done  bool
	val   cval
	err   error
}

type varDecl struct {
	name  string
	typ   ast.Expr
	value ast.Expr
	index int  // the result of value this var takes, when tuple
	tuple bool // value is one call that yields every var of the spec
	file  *srcFile
	busy  bool
}

// cval is an evaluated constant: its value, its type as rendered, and for
// a typed constant the predeclared type underneath it.
type cval struct {
	v     constant.Value
	typ   string
	basic string
}

func undescribed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrUndescribed, fmt.Sprintf(format, args...))
}

func newLoader(dir string) (*loader, error) {
	l := &loader{fset: token.NewFileSet(), byDir: map[string]*pkgInfo{}, names: map[string]string{}}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", dir, err)
	}
	for d := abs; ; d = filepath.Dir(d) {
		data, err := readGoMod(d)
		if err == nil {
			if path := modulePath(data); path != "" {
				l.modRoot, l.modPath = d, path
			}
			break
		}
		if filepath.Dir(d) == d {
			break
		}
	}
	return l, nil
}


// readGoMod reads the go.mod in dir through an os.Root opened on dir, so
// the name read cannot leave the directory being searched.
func readGoMod(dir string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", dir, err)
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile("go.mod")
}

// modulePath is the module path a go.mod declares, or "".
func modulePath(data []byte) string {
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "module" {
			return strings.Trim(fields[1], `"`)
		}
	}
	return ""
}

func (l *loader) inModule(path string) bool {
	return l.modPath != "" && (path == l.modPath || strings.HasPrefix(path, l.modPath+"/"))
}

// gorootDir is the standard library source root.
func (l *loader) gorootDir() string {
	if l.goroot == "" {
		l.goroot = build.Default.GOROOT
		if l.goroot == "" {
			out, err := exec.Command("go", "env", "GOROOT").Output()
			if err == nil {
				l.goroot = strings.TrimSpace(string(out))
			}
		}
	}
	return l.goroot
}

// dirOf is the source directory of an import path, or "" for a package
// outside the module and the standard library.
func (l *loader) dirOf(path string) string {
	if l.inModule(path) {
		return filepath.Join(l.modRoot, filepath.FromSlash(strings.TrimPrefix(path, l.modPath)))
	}
	if first, _, _ := strings.Cut(path, "/"); !strings.Contains(first, ".") && l.gorootDir() != "" {
		return filepath.Join(l.gorootDir(), "src", filepath.FromSlash(path))
	}
	return ""
}

// pathOf is the import path of a directory inside the module, or "".
func (l *loader) pathOf(dir string) string {
	if l.modRoot == "" {
		return ""
	}
	rel, err := filepath.Rel(l.modRoot, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ""
	}
	if rel == "." {
		return l.modPath
	}
	return l.modPath + "/" + filepath.ToSlash(rel)
}

func goFiles(dir string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", dir, err)
	}
	out := files[:0]
	for _, f := range files {
		if !strings.HasSuffix(f, "_test.go") {
			out = append(out, f)
		}
	}
	return out, nil
}

// loadRoot parses the dumped package: every non-test file, whatever its
// build constraints.
func (l *loader) loadRoot(dir string) (*pkgInfo, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", dir, err)
	}
	return l.load(dir, abs, l.pathOf(abs), true)
}

// loadPath parses the package at an import path. Only files of the
// package's majority name count, which leaves out generator programs.
func (l *loader) loadPath(path string) (*pkgInfo, error) {
	dir := l.dirOf(path)
	if dir == "" {
		return nil, undescribed("no source for import %q outside the module and the standard library", path)
	}
	return l.load(dir, dir, path, false)
}

func (l *loader) load(dir, abs, path string, root bool) (*pkgInfo, error) {
	if p, ok := l.byDir[abs]; ok {
		return p, nil
	}
	names, err := goFiles(dir)
	if err != nil {
		return nil, err
	}
	p := &pkgInfo{
		path: path, root: root,
		types: map[string][]typeDecl{}, funcs: map[string][]funcDecl{}, methods: map[string][]funcDecl{},
		consts: map[string][]*constDecl{}, vars: map[string][]*varDecl{},
	}
	l.byDir[abs] = p
	counts := map[string]int{}
	var parsed []*srcFile
	for _, name := range names {
		f, err := parser.ParseFile(l.fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrParse, err)
		}
		match, err := build.Default.MatchFile(dir, filepath.Base(name))
		parsed = append(parsed, &srcFile{base: filepath.Base(name), ast: f, pkg: p, match: match && err == nil})
		counts[f.Name.Name]++
	}
	p.name = majority(counts)
	for _, sf := range parsed {
		if root || sf.ast.Name.Name == p.name {
			p.files = append(p.files, sf)
			p.index(sf)
		}
	}
	return p, nil
}

func majority(counts map[string]int) string {
	best := ""
	for name, n := range counts {
		if best == "" || n > counts[best] || (n == counts[best] && name < best) {
			best = name
		}
	}
	return best
}

func (p *pkgInfo) index(sf *srcFile) {
	for _, decl := range sf.ast.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil {
				p.funcs[d.Name.Name] = append(p.funcs[d.Name.Name], funcDecl{d, sf})
			} else if r := receiverName(d.Recv.List[0].Type); r != "" {
				p.methods[r] = append(p.methods[r], funcDecl{d, sf})
			}
		case *ast.GenDecl:
			p.indexGen(d, sf)
		}
	}
}

func (p *pkgInfo) indexGen(d *ast.GenDecl, sf *srcFile) {
	var typ ast.Expr
	var values []ast.Expr
	for i, spec := range d.Specs {
		switch s := spec.(type) {
		case *ast.TypeSpec:
			p.types[s.Name.Name] = append(p.types[s.Name.Name], typeDecl{s, sf})
		case *ast.ValueSpec:
			if d.Tok == token.CONST {
				// A spec with neither type nor values repeats the previous one.
				if s.Type != nil || len(s.Values) > 0 {
					typ, values = s.Type, s.Values
				}
				for j, n := range s.Names {
					c := &constDecl{name: n.Name, typ: typ, iota: i, file: sf}
					if j < len(values) {
						c.value = values[j]
					}
					p.consts[n.Name] = append(p.consts[n.Name], c)
				}
				continue
			}
			for j, n := range s.Names {
				v := &varDecl{name: n.Name, typ: s.Type, file: sf}
				switch {
				case len(s.Values) == len(s.Names):
					v.value = s.Values[j]
				case len(s.Values) == 1:
					v.value, v.index, v.tuple = s.Values[0], j, true
				}
				p.vars[n.Name] = append(p.vars[n.Name], v)
			}
		}
	}
}

// pick chooses, among declarations of one name, the one for the platform
// the tool runs on, when a reference must resolve to a single one.
func pick[T any](decls []T, file func(T) *srcFile) T {
	for _, d := range decls {
		if file(d).match {
			return d
		}
	}
	return decls[0]
}

// packageName is the name of the package at an import path, read from its
// package clauses, or guessed from the path when it has no source here.
func (l *loader) packageName(path string) string {
	if name, ok := l.names[path]; ok {
		return name
	}
	name := ""
	if dir := l.dirOf(path); dir != "" {
		files, _ := goFiles(dir)
		counts := map[string]int{}
		for _, f := range files {
			if af, err := parser.ParseFile(l.fset, f, nil, parser.PackageClauseOnly); err == nil {
				counts[af.Name.Name]++
			}
		}
		name = majority(counts)
	}
	if name == "" {
		elems := strings.Split(path, "/")
		name = elems[len(elems)-1]
		if len(elems) > 1 && len(name) > 1 && name[0] == 'v' && strings.Trim(name[1:], "0123456789") == "" {
			name = elems[len(elems)-2]
		}
		name = strings.TrimPrefix(name, "go-")
		if i := strings.IndexAny(name, ".-"); i > 0 {
			name = name[:i]
		}
	}
	l.names[path] = name
	return name
}

// importPath resolves a package name used in sf to its import path.
func (l *loader) importPath(sf *srcFile, name string) (string, error) {
	for _, imp := range sf.ast.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		local := ""
		if imp.Name != nil {
			local = imp.Name.Name
		} else {
			local = l.packageName(path)
		}
		if local == name {
			return path, nil
		}
	}
	return "", undescribed("%s: no import named %s", sf.base, name)
}

// scope holds the type parameter names in force.
type scope map[string]bool

func (s scope) with(names ...string) scope {
	out := scope{}
	for k := range s {
		out[k] = true
	}
	for _, n := range names {
		out[n] = true
	}
	return out
}

func (l *loader) typeStr(sf *srcFile, e ast.Expr, tp scope) (string, error) {
	switch t := e.(type) {
	case *ast.Ident:
		if tp[t.Name] || predeclared[t.Name] || sf.pkg.root || sf.pkg.path == "" {
			return t.Name, nil
		}
		return sf.pkg.path + "." + t.Name, nil
	case *ast.SelectorExpr:
		x, ok := t.X.(*ast.Ident)
		if !ok {
			return "", undescribed("%s: unsupported qualified type", sf.base)
		}
		path, err := l.importPath(sf, x.Name)
		if err != nil {
			return "", err
		}
		return path + "." + t.Sel.Name, nil
	case *ast.StarExpr:
		return l.wrap(sf, "*", t.X, "", tp)
	case *ast.ParenExpr:
		return l.wrap(sf, "(", t.X, ")", tp)
	case *ast.Ellipsis:
		return l.wrap(sf, "...", t.Elt, "", tp)
	case *ast.UnaryExpr:
		return l.wrap(sf, t.Op.String(), t.X, "", tp)
	case *ast.ArrayType:
		return l.arrayStr(sf, t, tp)
	case *ast.MapType:
		k, err := l.typeStr(sf, t.Key, tp)
		if err != nil {
			return "", err
		}
		return l.wrap(sf, "map["+k+"]", t.Value, "", tp)
	case *ast.ChanType:
		prefix := "chan "
		switch t.Dir {
		case ast.SEND:
			prefix = "chan<- "
		case ast.RECV:
			prefix = "<-chan "
		}
		return l.wrap(sf, prefix, t.Value, "", tp)
	case *ast.FuncType:
		sig, err := l.sigStr(sf, t, tp)
		return "func" + sig, err
	case *ast.InterfaceType:
		parts, err := l.interfaceParts(sf, t, tp)
		return "interface{" + strings.Join(parts, "; ") + "}", err
	case *ast.StructType:
		parts, err := l.structParts(sf, t, tp)
		return "struct{" + strings.Join(parts, "; ") + "}", err
	case *ast.IndexExpr:
		return l.indexStr(sf, t.X, []ast.Expr{t.Index}, tp)
	case *ast.IndexListExpr:
		return l.indexStr(sf, t.X, t.Indices, tp)
	case *ast.BinaryExpr:
		x, err := l.typeStr(sf, t.X, tp)
		if err != nil {
			return "", err
		}
		return l.wrap(sf, x+" "+t.Op.String()+" ", t.Y, "", tp)
	}
	return "", undescribed("%s: unsupported type expression %T", sf.base, e)
}

func (l *loader) wrap(sf *srcFile, prefix string, e ast.Expr, suffix string, tp scope) (string, error) {
	s, err := l.typeStr(sf, e, tp)
	if err != nil {
		return "", err
	}
	return prefix + s + suffix, nil
}

func (l *loader) arrayStr(sf *srcFile, t *ast.ArrayType, tp scope) (string, error) {
	if t.Len == nil {
		return l.wrap(sf, "[]", t.Elt, "", tp)
	}
	n, err := l.constExpr(sf, t.Len, -1)
	if err != nil {
		return "", err
	}
	return l.wrap(sf, "["+n.v.ExactString()+"]", t.Elt, "", tp)
}

func isEllipsis(e ast.Expr) bool {
	_, ok := e.(*ast.Ellipsis)
	return ok
}

// arrayLitType is the type of an array literal [...]T{...}: its length is
// the number of its elements, which keyed elements would change.
func (l *loader) arrayLitType(sf *srcFile, at *ast.ArrayType, elts []ast.Expr) (string, error) {
	for _, e := range elts {
		if _, ok := e.(*ast.KeyValueExpr); ok {
			return "", undescribed("%s: array literal with keyed elements", sf.base)
		}
	}
	return l.wrap(sf, "["+strconv.Itoa(len(elts))+"]", at.Elt, "", nil)
}

func (l *loader) indexStr(sf *srcFile, x ast.Expr, indices []ast.Expr, tp scope) (string, error) {
	base, err := l.typeStr(sf, x, tp)
	if err != nil {
		return "", err
	}
	args, err := l.list(sf, indices, tp)
	return base + "[" + strings.Join(args, ", ") + "]", err
}

func (l *loader) list(sf *srcFile, exprs []ast.Expr, tp scope) ([]string, error) {
	out := make([]string, 0, len(exprs))
	for _, e := range exprs {
		s, err := l.typeStr(sf, e, tp)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// fieldTypes renders the types of a parameter or result list, one per
// name, without the names.
func (l *loader) fieldTypes(sf *srcFile, list *ast.FieldList, tp scope) ([]string, error) {
	if list == nil {
		return nil, nil
	}
	var out []string
	for _, f := range list.List {
		s, err := l.typeStr(sf, f.Type, tp)
		if err != nil {
			return nil, err
		}
		for range max(1, len(f.Names)) {
			out = append(out, s)
		}
	}
	return out, nil
}

func (l *loader) sigStr(sf *srcFile, ft *ast.FuncType, tp scope) (string, error) {
	params, err := l.fieldTypes(sf, ft.Params, tp)
	if err != nil {
		return "", err
	}
	results, err := l.fieldTypes(sf, ft.Results, tp)
	if err != nil {
		return "", err
	}
	s := "(" + strings.Join(params, ", ") + ")"
	switch len(results) {
	case 0:
	case 1:
		s += " " + results[0]
	default:
		s += " (" + strings.Join(results, ", ") + ")"
	}
	return s, nil
}

func (l *loader) interfaceParts(sf *srcFile, t *ast.InterfaceType, tp scope) ([]string, error) {
	var parts []string
	for _, m := range t.Methods.List {
		if len(m.Names) == 0 {
			s, err := l.typeStr(sf, m.Type, tp)
			if err != nil {
				return nil, err
			}
			parts = append(parts, s)
			continue
		}
		ft, ok := m.Type.(*ast.FuncType)
		if !ok {
			return nil, undescribed("%s: interface method %s is not a function", sf.base, m.Names[0].Name)
		}
		sig, err := l.sigStr(sf, ft, tp)
		if err != nil {
			return nil, err
		}
		for _, n := range m.Names {
			parts = append(parts, n.Name+sig)
		}
	}
	return parts, nil
}

func (l *loader) structParts(sf *srcFile, t *ast.StructType, tp scope) ([]string, error) {
	var parts []string
	for _, f := range t.Fields.List {
		s, err := l.typeStr(sf, f.Type, tp)
		if err != nil {
			return nil, err
		}
		s += tagStr(f)
		if len(f.Names) == 0 {
			parts = append(parts, s)
		}
		for _, n := range f.Names {
			parts = append(parts, n.Name+" "+s)
		}
	}
	return parts, nil
}

// tagStr renders a field's tag as a quoted Go string, so it holds no tab or
// newline, or "" when the field has none.
func tagStr(f *ast.Field) string {
	if f.Tag == nil {
		return ""
	}
	tag, err := strconv.Unquote(f.Tag.Value)
	if err != nil {
		tag = f.Tag.Value
	}
	return " " + strconv.Quote(tag)
}

// typeParams renders a type parameter list as [K comparable, V any] and
// returns the scope it opens.
func (l *loader) typeParams(sf *srcFile, list *ast.FieldList, outer scope) (string, scope, error) {
	if list == nil || len(list.List) == 0 {
		return "", outer, nil
	}
	var names []string
	for _, f := range list.List {
		for _, n := range f.Names {
			names = append(names, n.Name)
		}
	}
	tp := outer.with(names...)
	var parts []string
	for _, f := range list.List {
		c, err := l.typeStr(sf, f.Type, tp)
		if err != nil {
			return "", nil, err
		}
		for _, n := range f.Names {
			parts = append(parts, n.Name+" "+c)
		}
	}
	return "[" + strings.Join(parts, ", ") + "]", tp, nil
}

// receiver renders a method receiver as T or (*T), with type parameters,
// and returns the scope they open.
func (l *loader) receiver(sf *srcFile, recv ast.Expr) (string, scope, error) {
	star := false
	if s, ok := recv.(*ast.StarExpr); ok {
		star, recv = true, s.X
	}
	var names []string
	switch r := recv.(type) {
	case *ast.IndexExpr:
		names = identNames(r.Index)
	case *ast.IndexListExpr:
		names = identNames(r.Indices...)
	}
	tp := scope{}.with(names...)
	s, err := l.typeStr(sf, recv, tp)
	if err != nil {
		return "", nil, err
	}
	if star {
		s = "(*" + s + ")"
	}
	return s, tp, nil
}

func identNames(exprs ...ast.Expr) []string {
	var out []string
	for _, e := range exprs {
		if id, ok := e.(*ast.Ident); ok {
			out = append(out, id.Name)
		}
	}
	return out
}

func isStar(recv ast.Expr) bool {
	_, ok := recv.(*ast.StarExpr)
	return ok
}

// facts returns the description lines of every exported declaration of the
// dumped package p.
func (l *loader) facts(p *pkgInfo) ([]Entry, error) {
	var out []Entry
	add := func(kind, name, file string) { out = append(out, Entry{Kind: kind, Name: name, File: file}) }
	for _, name := range sortedKeys(p.funcs) {
		if !ast.IsExported(name) {
			continue
		}
		for _, fd := range p.funcs[name] {
			tps, tp, err := l.typeParams(fd.file, fd.decl.Type.TypeParams, scope{})
			if err != nil {
				return nil, fmt.Errorf("func %s (%s): %w", name, fd.file.base, err)
			}
			sig, err := l.sigStr(fd.file, fd.decl.Type, tp)
			if err != nil {
				return nil, fmt.Errorf("func %s (%s): %w", name, fd.file.base, err)
			}
			add("sig", name+tps+" func"+sig, fd.file.base)
		}
	}
	for _, recv := range sortedKeys(p.methods) {
		if !ast.IsExported(recv) {
			continue
		}
		for _, fd := range p.methods[recv] {
			if !fd.decl.Name.IsExported() {
				continue
			}
			label, tp, err := l.receiver(fd.file, fd.decl.Recv.List[0].Type)
			if err == nil {
				var sig string
				sig, err = l.sigStr(fd.file, fd.decl.Type, tp)
				add("sig", label+"."+fd.decl.Name.Name+" func"+sig, fd.file.base)
			}
			if err != nil {
				return nil, fmt.Errorf("method %s.%s (%s): %w", recv, fd.decl.Name.Name, fd.file.base, err)
			}
		}
	}
	for _, name := range sortedKeys(p.types) {
		if !ast.IsExported(name) {
			continue
		}
		for _, td := range p.types[name] {
			entries, err := l.typeFacts(name, td, td.file.base, map[*ast.TypeSpec]bool{})
			if err != nil {
				return nil, fmt.Errorf("type %s (%s): %w", name, td.file.base, err)
			}
			out = append(out, entries...)
		}
	}
	for _, name := range sortedKeys(p.consts) {
		if !ast.IsExported(name) {
			continue
		}
		for _, c := range p.consts[name] {
			v, err := l.constOf(c)
			if err != nil {
				return nil, fmt.Errorf("const %s (%s): %w", name, c.file.base, err)
			}
			add("constval", name+" "+v.typ+" = "+v.v.ExactString(), c.file.base)
		}
	}
	for _, name := range sortedKeys(p.vars) {
		if !ast.IsExported(name) {
			continue
		}
		for _, v := range p.vars[name] {
			t, err := l.varType(v)
			if err != nil {
				return nil, fmt.Errorf("var %s (%s): %w", name, v.file.base, err)
			}
			add("vartype", name+" "+t, v.file.base)
		}
	}
	return out, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// typeFacts describes type td under the name owner: its type parameters,
// and either the alias target and, for a target in this module, the
// target's members, or the type's own fields, methods or underlying type.
// Methods of a type the dumped package declares are recorded by facts.
func (l *loader) typeFacts(owner string, td typeDecl, file string, seen map[*ast.TypeSpec]bool) ([]Entry, error) {
	var out []Entry
	tps, tp, err := l.typeParams(td.file, td.spec.TypeParams, scope{})
	if err != nil {
		return nil, err
	}
	if tps != "" {
		out = append(out, Entry{Kind: "typeparams", Name: owner + tps, File: file})
	}
	if td.spec.Assign.IsValid() {
		target, err := l.typeStr(td.file, td.spec.Type, tp)
		if err != nil {
			return nil, err
		}
		out = append(out, Entry{Kind: "aliasof", Name: owner + " = " + target, File: file})
		members, err := l.aliasMembers(owner, td, file, seen)
		return append(out, members...), err
	}
	body, err := l.bodyFacts(owner, td, tp, file)
	return append(out, body...), err
}

// bodyFacts describes the type literal of td under the name owner.
func (l *loader) bodyFacts(owner string, td typeDecl, tp scope, file string) ([]Entry, error) {
	var out []Entry
	add := func(kind, name string) { out = append(out, Entry{Kind: kind, Name: name, File: file}) }
	switch t := td.spec.Type.(type) {
	case *ast.StructType:
		opaque := false
		for _, f := range t.Fields.List {
			s, err := l.typeStr(td.file, f.Type, tp)
			if err != nil {
				return nil, err
			}
			if len(f.Names) == 0 {
				add("embed", owner+" "+s+tagStr(f))
				continue
			}
			for _, n := range f.Names {
				if n.IsExported() {
					add("field", owner+"."+n.Name+" "+s+tagStr(f))
				} else {
					opaque = true
				}
			}
		}
		if opaque {
			// Adding the first unexported field breaks unkeyed literals.
			add("opaque", owner)
		}
	case *ast.InterfaceType:
		for _, m := range t.Methods.List {
			if len(m.Names) == 0 {
				s, err := l.typeStr(td.file, m.Type, tp)
				if err != nil {
					return nil, err
				}
				add("embed", owner+" "+s)
				continue
			}
			ft, ok := m.Type.(*ast.FuncType)
			if !ok {
				return nil, undescribed("interface method %s is not a function", m.Names[0].Name)
			}
			sig, err := l.sigStr(td.file, ft, tp)
			if err != nil {
				return nil, err
			}
			for _, n := range m.Names {
				add("ifacesig", owner+"."+n.Name+" func"+sig)
			}
		}
	default:
		s, err := l.typeStr(td.file, td.spec.Type, tp)
		if err != nil {
			return nil, err
		}
		add("underlying", owner+" "+s)
	}
	return out, nil
}

// resolveType finds the declarations of the named type e refers to in sf,
// when it is a type of this module: through pointers and instantiations,
// and through aliases to their final target. It returns nil for a
// predeclared type, a type outside the module, or a type literal.
func (l *loader) resolveType(sf *srcFile, e ast.Expr) ([]typeDecl, error) {
	for {
		switch t := e.(type) {
		case *ast.StarExpr:
			e = t.X
			continue
		case *ast.ParenExpr:
			e = t.X
			continue
		case *ast.IndexExpr:
			e = t.X
			continue
		case *ast.IndexListExpr:
			e = t.X
			continue
		}
		break
	}
	var p *pkgInfo
	var name string
	switch t := e.(type) {
	case *ast.Ident:
		if predeclared[t.Name] {
			return nil, nil
		}
		p, name = sf.pkg, t.Name
	case *ast.SelectorExpr:
		x, ok := t.X.(*ast.Ident)
		if !ok {
			return nil, nil
		}
		path, err := l.importPath(sf, x.Name)
		if err != nil {
			return nil, err
		}
		if !l.inModule(path) {
			return nil, nil
		}
		if p, err = l.loadPath(path); err != nil {
			return nil, err
		}
		name = t.Sel.Name
	default:
		return nil, nil
	}
	decls := p.types[name]
	if len(decls) == 0 {
		return nil, undescribed("no type %s in package %s", name, p.name)
	}
	return decls, nil
}

// aliasMembers describes, under the alias's name owner, the members of the
// type alias td names when that type is declared in this module: its
// exported fields or interface methods, its methods, and the fields and
// methods promoted from the types it embeds.
func (l *loader) aliasMembers(owner string, td typeDecl, file string, seen map[*ast.TypeSpec]bool) ([]Entry, error) {
	if seen[td.spec] {
		return nil, nil
	}
	seen[td.spec] = true
	targets, err := l.resolveType(td.file, td.spec.Type)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, target := range targets {
		if target.spec.Assign.IsValid() {
			members, err := l.aliasMembers(owner, target, file, seen)
			if err != nil {
				return nil, err
			}
			out = append(out, members...)
			continue
		}
		members, err := l.members(owner, target, file, 0)
		if err != nil {
			return nil, err
		}
		names := map[string]bool{}
		for _, m := range members {
			names[m.member] = true
			out = append(out, m.Entry)
		}
		promoted, err := l.promoted(owner, target, file, names)
		if err != nil {
			return nil, err
		}
		out = append(out, promoted...)
	}
	return out, nil
}

// member is one description line of a field or method, with the member's
// name, which the promotion rules compare.
type member struct {
	Entry
	member string
}

// members describes the exported fields, interface methods and methods of
// td under owner. At depth 0 a struct's embedded fields are embed lines and
// a non-struct type records its underlying type; deeper, an embedded field
// is a promoted field like any other.
func (l *loader) members(owner string, td typeDecl, file string, depth int) ([]member, error) {
	_, tp, err := l.typeParams(td.file, td.spec.TypeParams, scope{})
	if err != nil {
		return nil, err
	}
	var out []member
	if depth == 0 {
		body, err := l.bodyFacts(owner, td, tp, file)
		if err != nil {
			return nil, err
		}
		for _, e := range body {
			out = append(out, member{e, memberName(owner, e)})
		}
	} else {
		body, err := l.promotedBody(owner, td, tp, file)
		if err != nil {
			return nil, err
		}
		out = append(out, body...)
	}
	for _, fd := range td.file.pkg.methods[td.spec.Name.Name] {
		if !fd.decl.Name.IsExported() {
			continue
		}
		_, mtp, err := l.receiver(fd.file, fd.decl.Recv.List[0].Type)
		if err != nil {
			return nil, err
		}
		sig, err := l.sigStr(fd.file, fd.decl.Type, mtp)
		if err != nil {
			return nil, err
		}
		label := owner
		if isStar(fd.decl.Recv.List[0].Type) {
			label = "(*" + owner + ")"
		}
		out = append(out, member{Entry{Kind: "sig", Name: label + "." + fd.decl.Name.Name + " func" + sig, File: file}, fd.decl.Name.Name})
	}
	return out, nil
}

// memberName is the field or method name a description line is about, or
// "" for a line that names no member.
func memberName(owner string, e Entry) string {
	if e.Kind != "field" && e.Kind != "ifacesig" {
		return ""
	}
	rest := strings.TrimPrefix(e.Name, owner+".")
	name, _, _ := strings.Cut(rest, " ")
	return name
}

// promotedBody describes the fields or interface methods of an embedded
// type td under owner: an embedded field is itself a promoted field, named
// by its type.
func (l *loader) promotedBody(owner string, td typeDecl, tp scope, file string) ([]member, error) {
	var out []member
	switch t := td.spec.Type.(type) {
	case *ast.StructType:
		for _, f := range t.Fields.List {
			s, err := l.typeStr(td.file, f.Type, tp)
			if err != nil {
				return nil, err
			}
			names := make([]string, 0, len(f.Names))
			for _, n := range f.Names {
				names = append(names, n.Name)
			}
			if len(f.Names) == 0 {
				names = append(names, receiverName(f.Type))
			}
			for _, n := range names {
				if ast.IsExported(n) {
					out = append(out, member{Entry{Kind: "field", Name: owner + "." + n + " " + s + tagStr(f), File: file}, n})
				}
			}
		}
	case *ast.InterfaceType:
		body, err := l.bodyFacts(owner, td, tp, file)
		if err != nil {
			return nil, err
		}
		for _, e := range body {
			if e.Kind == "ifacesig" {
				out = append(out, member{e, memberName(owner, e)})
			}
		}
	}
	return out, nil
}

// embedded returns the module types td embeds.
func (l *loader) embedded(td typeDecl) ([]typeDecl, error) {
	var fields []*ast.Field
	switch t := td.spec.Type.(type) {
	case *ast.StructType:
		fields = t.Fields.List
	case *ast.InterfaceType:
		fields = t.Methods.List
	}
	var out []typeDecl
	for _, f := range fields {
		if len(f.Names) > 0 {
			continue
		}
		decls, err := l.resolveType(td.file, f.Type)
		if err != nil {
			return nil, err
		}
		for _, d := range decls {
			if d.spec.Assign.IsValid() {
				more, err := l.resolveType(d.file, d.spec.Type)
				if err != nil {
					return nil, err
				}
				out = append(out, more...)
				continue
			}
			out = append(out, d)
		}
	}
	return out, nil
}

// promoted describes the members start's embedded module types promote to
// owner, level by level: a name already present at a shallower depth is
// shadowed, and a name two types at the same depth both supply, with
// different descriptions, is ambiguous and promoted by neither.
func (l *loader) promoted(owner string, start typeDecl, file string, shadow map[string]bool) ([]Entry, error) {
	visited := map[*ast.TypeSpec]bool{start.spec: true}
	level, err := l.embedded(start)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for depth := 1; len(level) > 0; depth++ {
		found := map[string]map[string]Entry{}
		var next []typeDecl
		for _, td := range level {
			if visited[td.spec] {
				continue
			}
			visited[td.spec] = true
			members, err := l.members(owner, td, file, depth)
			if err != nil {
				return nil, err
			}
			for _, m := range members {
				if found[m.member] == nil {
					found[m.member] = map[string]Entry{}
				}
				found[m.member][m.String()] = m.Entry
			}
			more, err := l.embedded(td)
			if err != nil {
				return nil, err
			}
			next = append(next, more...)
		}
		for name, entries := range found {
			if !shadow[name] && len(entries) == 1 {
				for _, e := range entries {
					out = append(out, e)
				}
			}
			shadow[name] = true
		}
		level = next
	}
	return out, nil
}

// constOf evaluates a constant declaration once.
func (l *loader) constOf(c *constDecl) (cval, error) {
	if c.done {
		return c.val, c.err
	}
	if c.busy {
		return cval{}, undescribed("constant %s refers to itself", c.name)
	}
	c.busy = true
	if c.value == nil {
		c.err = undescribed("constant %s has no value", c.name)
	} else {
		c.val, c.err = l.constExpr(c.file, c.value, c.iota)
		if c.err == nil && c.typ != nil {
			c.val, c.err = l.convert(c.file, c.typ, c.val)
		}
	}
	c.busy, c.done = false, true
	return c.val, c.err
}

var untypedRank = map[string]int{"untyped int": 1, "untyped rune": 2, "untyped float": 3, "untyped complex": 4}

func isUntyped(typ string) bool { return strings.HasPrefix(typ, "untyped ") }

// constExpr evaluates a constant expression of sf; iota is -1 outside a
// constant declaration.
func (l *loader) constExpr(sf *srcFile, e ast.Expr, iota int) (cval, error) {
	switch t := e.(type) {
	case *ast.BasicLit:
		v := constant.MakeFromLiteral(t.Value, t.Kind, 0)
		typ := map[token.Token]string{
			token.INT: "untyped int", token.FLOAT: "untyped float", token.IMAG: "untyped complex",
			token.CHAR: "untyped rune", token.STRING: "untyped string",
		}[t.Kind]
		if v.Kind() == constant.Unknown {
			return cval{}, undescribed("bad literal %s", t.Value)
		}
		return cval{v: v, typ: typ}, nil
	case *ast.ParenExpr:
		return l.constExpr(sf, t.X, iota)
	case *ast.Ident:
		return l.constIdent(sf, t.Name, iota)
	case *ast.SelectorExpr:
		x, ok := t.X.(*ast.Ident)
		if !ok {
			return cval{}, undescribed("%s: not a constant expression", sf.base)
		}
		path, err := l.importPath(sf, x.Name)
		if err != nil {
			return cval{}, err
		}
		p, err := l.loadPath(path)
		if err != nil {
			return cval{}, err
		}
		decls := p.consts[t.Sel.Name]
		if len(decls) == 0 {
			return cval{}, undescribed("no constant %s.%s", path, t.Sel.Name)
		}
		return l.constOf(pick(decls, func(c *constDecl) *srcFile { return c.file }))
	case *ast.UnaryExpr:
		x, err := l.constExpr(sf, t.X, iota)
		if err != nil {
			return cval{}, err
		}
		prec := uint(0)
		if t.Op == token.XOR {
			prec = unsignedBits[x.basic]
		}
		x.v = constant.UnaryOp(t.Op, x.v, prec)
		return x, nil
	case *ast.BinaryExpr:
		return l.constBinary(sf, t, iota)
	case *ast.CallExpr:
		return l.constCall(sf, t, iota)
	}
	return cval{}, undescribed("%s: not a constant expression", sf.base)
}

var unsignedBits = map[string]uint{"uint8": 8, "uint16": 16, "uint32": 32, "uint64": 64, "uint": 64, "uintptr": 64}

func (l *loader) constIdent(sf *srcFile, name string, iota int) (cval, error) {
	switch name {
	case "iota":
		if iota < 0 {
			return cval{}, undescribed("iota outside a constant declaration")
		}
		return cval{v: constant.MakeInt64(int64(iota)), typ: "untyped int"}, nil
	case "true", "false":
		return cval{v: constant.MakeBool(name == "true"), typ: "untyped bool"}, nil
	}
	decls := sf.pkg.consts[name]
	if len(decls) == 0 {
		return cval{}, undescribed("%s: %s is not a constant", sf.base, name)
	}
	return l.constOf(pick(decls, func(c *constDecl) *srcFile { return c.file }))
}

func (l *loader) constBinary(sf *srcFile, t *ast.BinaryExpr, iota int) (cval, error) {
	x, err := l.constExpr(sf, t.X, iota)
	if err != nil {
		return cval{}, err
	}
	y, err := l.constExpr(sf, t.Y, iota)
	if err != nil {
		return cval{}, err
	}
	switch t.Op {
	case token.SHL, token.SHR:
		s, ok := constant.Uint64Val(constant.ToInt(y.v))
		if !ok {
			return cval{}, undescribed("%s: bad shift count", sf.base)
		}
		xi := constant.ToInt(x.v)
		if xi.Kind() != constant.Int {
			return cval{}, undescribed("%s: shift of a non-integer", sf.base)
		}
		if isUntyped(x.typ) {
			x.typ = "untyped int"
		}
		x.v = constant.Shift(xi, t.Op, uint(s))
		return x, nil
	case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
		return cval{v: constant.MakeBool(constant.Compare(x.v, t.Op, y.v)), typ: "untyped bool"}, nil
	}
	out := x
	switch {
	case !isUntyped(x.typ):
	case !isUntyped(y.typ):
		out = y
	case untypedRank[y.typ] > untypedRank[x.typ]:
		out = y
	}
	op := t.Op
	if (op == token.QUO || op == token.REM) && constant.Sign(y.v) == 0 {
		return cval{}, undescribed("%s: division by zero", sf.base)
	}
	integer := out.typ == "untyped int" || out.typ == "untyped rune" || intBasic(out.basic)
	if op == token.QUO && integer {
		op = token.QUO_ASSIGN // integer division
	}
	if integer {
		x.v, y.v = constant.ToInt(x.v), constant.ToInt(y.v)
	}
	out.v = constant.BinaryOp(x.v, op, y.v)
	return out, nil
}

func intBasic(b string) bool {
	return strings.HasPrefix(b, "int") || strings.HasPrefix(b, "uint")
}

func (l *loader) constCall(sf *srcFile, t *ast.CallExpr, iota int) (cval, error) {
	if len(t.Args) != 1 {
		return cval{}, undescribed("%s: not a constant expression", sf.base)
	}
	x, err := l.constExpr(sf, t.Args[0], iota)
	if err != nil {
		return cval{}, err
	}
	if id, ok := t.Fun.(*ast.Ident); ok && id.Name == "len" && x.v.Kind() == constant.String {
		return cval{v: constant.MakeInt64(int64(len(constant.StringVal(x.v)))), typ: "int", basic: "int"}, nil
	}
	return l.convert(sf, t.Fun, x)
}

// convert gives constant x the type typ names in sf.
func (l *loader) convert(sf *srcFile, typ ast.Expr, x cval) (cval, error) {
	name, err := l.typeStr(sf, typ, nil)
	if err != nil {
		return cval{}, err
	}
	basic, err := l.basicOf(sf, typ, 0)
	if err != nil {
		return cval{}, err
	}
	v := x.v
	switch {
	case intBasic(basic):
		v = constant.ToInt(v)
	case strings.HasPrefix(basic, "float"):
		v = constant.ToFloat(v)
	case strings.HasPrefix(basic, "complex"):
		v = constant.ToComplex(v)
	case basic == "string" && v.Kind() == constant.Int:
		v = constant.MakeString(codePointString(v))
	}
	if v.Kind() == constant.Unknown {
		return cval{}, undescribed("%s: %s does not convert to %s", sf.base, x.v.ExactString(), name)
	}
	return cval{v: v, typ: name, basic: basic}, nil
}


// codePointString is string(v) for a constant integer v, as Go converts
// it: the UTF-8 form of v when v is a valid code point, and U+FFFD for any
// other value (negative, a surrogate, above unicode.MaxRune, or too large
// for int64), never v cut down to a narrower integer.
func codePointString(v constant.Value) string {
	n, exact := constant.Int64Val(v)
	if !exact || n < 0 || n > unicode.MaxRune || (n >= 0xD800 && n <= 0xDFFF) {
		return string(unicode.ReplacementChar)
	}
	return string(rune(n))
}

// basicOf is the predeclared type underneath the type typ names in sf.
func (l *loader) basicOf(sf *srcFile, typ ast.Expr, depth int) (string, error) {
	if depth > 32 {
		return "", undescribed("%s: type chain too deep", sf.base)
	}
	switch t := typ.(type) {
	case *ast.ParenExpr:
		return l.basicOf(sf, t.X, depth+1)
	case *ast.Ident:
		switch t.Name {
		case "byte":
			return "uint8", nil
		case "rune":
			return "int32", nil
		}
		if predeclared[t.Name] {
			return t.Name, nil
		}
		decls := sf.pkg.types[t.Name]
		if len(decls) == 0 {
			return "", undescribed("%s: no type %s", sf.base, t.Name)
		}
		td := pick(decls, func(d typeDecl) *srcFile { return d.file })
		return l.basicOf(td.file, td.spec.Type, depth+1)
	case *ast.SelectorExpr:
		x, ok := t.X.(*ast.Ident)
		if !ok {
			break
		}
		path, err := l.importPath(sf, x.Name)
		if err != nil {
			return "", err
		}
		p, err := l.loadPath(path)
		if err != nil {
			return "", err
		}
		decls := p.types[t.Sel.Name]
		if len(decls) == 0 {
			return "", undescribed("no type %s.%s", path, t.Sel.Name)
		}
		td := pick(decls, func(d typeDecl) *srcFile { return d.file })
		return l.basicOf(td.file, td.spec.Type, depth+1)
	}
	return "", undescribed("%s: not a constant type", sf.base)
}

// defaultType is the type a variable initialized with constant c takes.
func defaultType(c cval) string {
	switch c.typ {
	case "untyped bool":
		return "bool"
	case "untyped int":
		return "int"
	case "untyped rune":
		return "rune"
	case "untyped float":
		return "float64"
	case "untyped complex":
		return "complex128"
	case "untyped string":
		return "string"
	}
	return c.typ
}

// varType is the declared or inferred type of a package variable.
func (l *loader) varType(v *varDecl) (string, error) {
	if v.typ != nil {
		return l.typeStr(v.file, v.typ, nil)
	}
	if v.busy {
		return "", undescribed("variable %s refers to itself", v.name)
	}
	v.busy = true
	defer func() { v.busy = false }()
	if v.value == nil {
		return "", undescribed("variable %s has neither type nor value", v.name)
	}
	if v.tuple {
		call, ok := ast.Unparen(v.value).(*ast.CallExpr)
		if !ok {
			return "", undescribed("variable %s: cannot infer its type", v.name)
		}
		return l.callResult(v.file, call, v.index)
	}
	return l.exprType(v.file, v.value)
}

// exprType infers the type of the initialiser of a package variable.
func (l *loader) exprType(sf *srcFile, e ast.Expr) (string, error) {
	if c, err := l.constExpr(sf, e, -1); err == nil {
		return defaultType(c), nil
	}
	switch t := e.(type) {
	case *ast.ParenExpr:
		return l.exprType(sf, t.X)
	case *ast.CompositeLit:
		if at, ok := t.Type.(*ast.ArrayType); ok && isEllipsis(at.Len) {
			return l.arrayLitType(sf, at, t.Elts)
		}
		if t.Type != nil {
			return l.typeStr(sf, t.Type, nil)
		}
	case *ast.UnaryExpr:
		if lit, ok := t.X.(*ast.CompositeLit); ok && t.Op == token.AND && lit.Type != nil {
			s, err := l.typeStr(sf, lit.Type, nil)
			return "*" + s, err
		}
	case *ast.FuncLit:
		return l.typeStr(sf, t.Type, nil)
	case *ast.Ident:
		if decls := sf.pkg.vars[t.Name]; len(decls) > 0 {
			return l.varType(pick(decls, func(v *varDecl) *srcFile { return v.file }))
		}
		if decls := sf.pkg.funcs[t.Name]; len(decls) > 0 {
			fd := pick(decls, func(f funcDecl) *srcFile { return f.file })
			return l.typeStr(fd.file, fd.decl.Type, nil)
		}
	case *ast.SelectorExpr:
		if x, ok := t.X.(*ast.Ident); ok {
			p, err := l.importedPkg(sf, x.Name)
			if err != nil {
				return "", err
			}
			if decls := p.vars[t.Sel.Name]; len(decls) > 0 {
				return l.varType(pick(decls, func(v *varDecl) *srcFile { return v.file }))
			}
			if decls := p.funcs[t.Sel.Name]; len(decls) > 0 {
				fd := pick(decls, func(f funcDecl) *srcFile { return f.file })
				return l.typeStr(fd.file, fd.decl.Type, nil)
			}
		}
	case *ast.CallExpr:
		return l.callResult(sf, t, 0)
	}
	return "", undescribed("%s: cannot infer the type of %s", sf.base, exprText(l.fset, e))
}

func (l *loader) importedPkg(sf *srcFile, name string) (*pkgInfo, error) {
	path, err := l.importPath(sf, name)
	if err != nil {
		return nil, err
	}
	return l.loadPath(path)
}

// callResult is the type of result index of a call: a conversion, a
// builtin, or a function of this or an imported package.
func (l *loader) callResult(sf *srcFile, call *ast.CallExpr, index int) (string, error) {
	fail := undescribed("%s: cannot infer the type of %s", sf.base, exprText(l.fset, call))
	var p *pkgInfo
	var name string
	switch f := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		if index == 0 && len(call.Args) > 0 {
			switch f.Name {
			case "new":
				s, err := l.typeStr(sf, call.Args[0], nil)
				return "*" + s, err
			case "make":
				return l.typeStr(sf, call.Args[0], nil)
			case "append":
				return l.exprType(sf, call.Args[0])
			case "len", "cap":
				return "int", nil
			}
		}
		p, name = sf.pkg, f.Name
		if predeclared[name] {
			return l.typeStr(sf, f, nil)
		}
	case *ast.SelectorExpr:
		x, ok := f.X.(*ast.Ident)
		if !ok {
			return "", fail
		}
		var err error
		if p, err = l.importedPkg(sf, x.Name); err != nil {
			return "", err
		}
		name = f.Sel.Name
	case *ast.ArrayType, *ast.MapType, *ast.ChanType, *ast.FuncType, *ast.StarExpr, *ast.InterfaceType:
		return l.typeStr(sf, f, nil)
	default:
		return "", fail
	}
	if decls := p.types[name]; len(decls) > 0 && index == 0 {
		return l.typeStr(sf, call.Fun, nil)
	}
	decls := p.funcs[name]
	if len(decls) == 0 {
		return "", fail
	}
	fd := pick(decls, func(f funcDecl) *srcFile { return f.file })
	if fd.decl.Type.TypeParams != nil {
		return "", fail // the result may depend on inferred type arguments
	}
	results, err := l.fieldTypes(fd.file, fd.decl.Type.Results, nil)
	if err != nil {
		return "", err
	}
	if index >= len(results) {
		return "", fail
	}
	return results[index], nil
}

func exprText(fset *token.FileSet, e ast.Expr) string {
	var b bytes.Buffer
	if err := printer.Fprint(&b, fset, e); err != nil {
		return fmt.Sprintf("%T", e)
	}
	return b.String()
}
