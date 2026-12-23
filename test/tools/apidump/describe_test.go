// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// moduleTree writes a module example.com/m holding files (slash-separated
// path relative to the module root -> source) and returns its root.
func moduleTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	files["go.mod"] = "module example.com/m\n\ngo 1.22\n"
	for name, src := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Dir(path), filepath.Base(path), src)
	}
	return root
}

// gadgetSource is the public package the signature tests change.
const gadgetSource = `package widget

import "example.com/m/internal/thing"

// Widget is a struct with a tagged field.
type Widget struct {
	A int ` + "`json:\"a\"`" + `
	B string
}

func New(name string, opts ...int) (*Widget, error) { return nil, nil }

func (w *Widget) Spin(n int) bool { return false }

type Level int

const (
	Low Level = iota
	High
)

// Part makes an internal type public.
type Part = thing.Part
`

// thingSource is the internal package widget.Part aliases.
const thingSource = `package thing

type Part struct {
	ID string
	Base
	hidden int
}

type Base struct{ Serial int }

func (p *Part) Name() string { return "" }
`

func widgetModule(t *testing.T, widget, thing string) string {
	t.Helper()
	return moduleTree(t, map[string]string{
		"pkg/widget/widget.go":      widget,
		"internal/thing/thing.go":   thing,
		"internal/thing/thing_x.go": "package thing\n\nconst unused = 1\n",
	})
}

// recordSurface writes the listing of every package under root/pkg, as make
// api-baseline does, and returns the listing directory.
func recordSurface(t *testing.T, root string) string {
	t.Helper()
	apis, err := DumpTree(filepath.Join(root, "pkg"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "surface")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for pkg, entries := range apis {
		writeFile(t, dir, ListingName(pkg), render(entries))
	}
	return dir
}

// TestSurfaceSeesSignatureChanges records the widget module, changes one
// thing, and holds the change to make the surface check fail naming the
// declaration.
func TestSurfaceSeesSignatureChanges(t *testing.T) {
	listing := recordSurface(t, widgetModule(t, gadgetSource, thingSource))
	for _, tc := range []struct {
		name          string
		widget, thing string
		want          string // the removed line; "" means the check passes
	}{
		{
			name:   "parameter type",
			widget: strings.Replace(gadgetSource, "opts ...int", "opts ...string", 1),
			want:   "sig\tNew func(string, ...int) (*Widget, error)",
		},
		{
			name:   "parameter count",
			widget: strings.Replace(gadgetSource, "Spin(n int)", "Spin(n, m int)", 1),
			want:   "sig\t(*Widget).Spin func(int) bool",
		},
		{
			name:   "result",
			widget: strings.Replace(gadgetSource, "(*Widget, error) { return nil, nil }", "*Widget { return nil }", 1),
			want:   "sig\tNew func(string, ...int) (*Widget, error)",
		},
		{
			name:   "receiver",
			widget: strings.Replace(gadgetSource, "(w *Widget) Spin", "(w Widget) Spin", 1),
			want:   "sig\t(*Widget).Spin func(int) bool",
		},
		{
			name:   "struct field type",
			widget: strings.Replace(gadgetSource, "B string", "B []byte", 1),
			want:   "field\tWidget.B string",
		},
		{
			name:   "struct tag",
			widget: strings.Replace(gadgetSource, `json:"a"`, `json:"alpha"`, 1),
			want:   "field\tWidget.A int \"json:\\\"a\\\"\"",
		},
		{
			name:   "const value",
			widget: strings.Replace(gadgetSource, "Low Level = iota", "Low Level = iota + 1", 1),
			want:   "constval\tHigh Level = 1",
		},
		{
			name:   "const type",
			widget: strings.Replace(gadgetSource, "Low Level = iota", "Low = iota", 1),
			want:   "constval\tLow Level = 0",
		},
		{
			name:  "field of an aliased type",
			thing: strings.Replace(thingSource, "ID string", "ID int", 1),
			want:  "field\tPart.ID string",
		},
		{
			name:  "method of an aliased type",
			thing: strings.Replace(thingSource, "Name() string", "Name() int", 1),
			want:  "sig\t(*Part).Name func() string",
		},
		{
			name:  "promoted field of an aliased type",
			thing: strings.Replace(thingSource, "Serial int", "Serial int64", 1),
			want:  "field\tPart.Serial int",
		},
		{
			name:  "first unexported field of an aliased type",
			thing: strings.Replace(thingSource, "\thidden int\n", "", 1),
			want:  "opaque\tPart",
		},
		{
			name: "renamed parameters",
			widget: strings.NewReplacer("name string", "label string", "opts ...int", "rest ...int",
				"Spin(n int)", "Spin(count int)").Replace(gadgetSource),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			widget, thing := tc.widget, tc.thing
			if widget == "" {
				widget = gadgetSource
			}
			if thing == "" {
				thing = thingSource
			}
			root := widgetModule(t, widget, thing)
			listings, err := ReadSurface(listing)
			if err != nil {
				t.Fatal(err)
			}
			apis, err := DumpTree(filepath.Join(root, "pkg"))
			if err != nil {
				t.Fatal(err)
			}
			err = CheckSurface(apis, listings)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("check failed: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrSurfaceChanged) {
				t.Fatalf("error %v, want %v", err, ErrSurfaceChanged)
			}
			if want := "removed (incompatible): widget: " + tc.want; !strings.Contains(err.Error(), want) {
				t.Fatalf("error does not contain %q:\n%v", want, err)
			}
		})
	}
}

// TestSurfaceIgnoresMovedDeclarations moves a function and a method to a
// file of their own: the listing does not change.
func TestSurfaceIgnoresMovedDeclarations(t *testing.T) {
	listing := recordSurface(t, widgetModule(t, gadgetSource, thingSource))
	moved := strings.NewReplacer(
		"func New(name string, opts ...int) (*Widget, error) { return nil, nil }\n", "",
		"func (w *Widget) Spin(n int) bool { return false }\n", "",
	).Replace(gadgetSource)
	root := moduleTree(t, map[string]string{
		"pkg/widget/widget.go":    moved,
		"pkg/widget/new.go":       "package widget\n\nfunc New(string, ...int) (*Widget, error) { return nil, nil }\n\nfunc (w *Widget) Spin(int) bool { return false }\n",
		"internal/thing/thing.go": thingSource,
	})
	if err := checkSurfaceTree(t, listing, filepath.Join(root, "pkg")); err != nil {
		t.Fatalf("check failed: %v", err)
	}
}

// kitSource uses every type form, constant form and variable initialiser
// the describer knows.
const kitSource = `package kit

import (
	"context"
	"errors"
	tm "time"

	"example.com/m/internal/thing"
)

type Map[K comparable, V any] map[K]V

type Num interface{ ~int | ~float64 }

type Level uint8

type Ch struct {
	In   <-chan int
	Out  chan<- string
	Both chan bool
	Arr  [Size]byte
	Fn   func(context.Context, ...string) (int, error)
	Anon struct{ X int "x"; *thing.Base }
	Any  interface{ M(int); context.Context }
	Ptr  *tm.Duration
	M    map[string][]int
	Grp  (int)
	Gen  Map[string, int]
	thing.Base
}

type RW interface {
	context.Context
	Read(p []byte) (n int, err error)
}

func Keys[K comparable, V any](m Map[K, V]) []K { return nil }

func (m Map[K, V]) Len() int { return 0 }

func Pair() (a, b int) { return 0, 0 }

const Size = 4 << 1

const (
	A     = 'a'
	B     = 1.5
	C     = 2i
	D     = "s" + "t"
	E     = len(D)
	F     = Size > 3
	G     = ^uint8(0)
	H     = tm.Second * 2
	I     = -Size / 3
	J     = 7 % 4
	K     = thing.Max
	L, L2 = iota, !true
	N     = float64(3)
	O     = complex128(1)
	P     = string(rune(65))
	Q     = 1.0 << 3
	R     uint16 = 0x10
	S     = Level(3) | 4
	T     = (2)
	U     = byte(1)
	W     = tm.Duration(5)
)

var (
	V1       = thing.New()
	V2, V3   = thing.Pair()
	V4       = &Ch{}
	V5       = Ch{}
	V6       = func(int) string { return "" }
	V8       = new(int)
	V9       = make([]string, 0)
	V10      = append([]int{}, 1)
	V11      = cap([]int{})
	V12      = []int(nil)
	V13      = int64(3)
	V14      = thing.Var
	V15      = thing.New
	V16      = V5
	V17      = (A)
	V18      int
	V19      = errors.New("x")
	V20      = Ch(V5)
	V21      = Map[string, int]{}
	V22      = Pair
	V23, V24 = Pair()
	V25      = error(nil)
	V26      = thing.Part{}
	V27      = [...]int{1, 2, 3}
	V28      = 1.5
	V29      = 2i
	V30      = "s"
	V31      = true
)

type Part = thing.Part
type Again = thing.Alias2
type IF = thing.Iface
type PL = thing.Plain
type Dur = tm.Duration
type Local = Ch
type Gen = thing.Box[int]
type Fn = func(int) error
`

const kitThing = `package thing

const Max = 10

var Var = 3

type Part struct {
	ID string
	Base
	Other
	hidden int
}

type Base struct {
	Serial int
	*Deep
	Shared int
}

type Other struct{ Shared string }

type Deep struct {
	Depth int
	Serial string
}

func (p *Part) Name() string { return "" }

func (b Base) Tag() string { return "" }

func (Deep) Dig() {}

func New() *Part { return nil }

func Pair() (int, string) { return 0, "" }

type Alias2 = Part

type Iface interface {
	Inner
	Get() int
}

type Inner interface{ Put(int) }

type Plain int

type Box[T any] struct{ V T }

func (b *Box[T]) Get() T { var v T; return v }
`

func TestDumpDescribesEveryForm(t *testing.T) {
	root := moduleTree(t, map[string]string{"pkg/kit/kit.go": kitSource, "internal/thing/thing.go": kitThing})
	entries, err := Dump(filepath.Join(root, "pkg", "kit"))
	if err != nil {
		t.Fatal(err)
	}
	got := render(entries)
	for _, want := range []string{
		"typeparams\tMap[K comparable, V any]\t",
		"underlying\tMap map[K]V\t",
		"embed\tNum ~int | ~float64\t",
		"field\tCh.In <-chan int\t",
		"field\tCh.Out chan<- string\t",
		"field\tCh.Both chan bool\t",
		"field\tCh.Arr [8]byte\t",
		"vartype\tV27 [3]int\t",
		"vartype\tV28 float64\t",
		"vartype\tV29 complex128\t",
		"vartype\tV30 string\t",
		"vartype\tV31 bool\t",
		"constval\tW time.Duration = 5\t",
		"field\tCh.Fn func(context.Context, ...string) (int, error)\t",
		"field\tCh.Anon struct{X int \"x\"; *example.com/m/internal/thing.Base}\t",
		"field\tCh.Any interface{M(int); context.Context}\t",
		"field\tCh.Ptr *time.Duration\t",
		"field\tCh.M map[string][]int\t",
		"field\tCh.Grp (int)\t",
		"field\tCh.Gen Map[string, int]\t",
		"embed\tCh example.com/m/internal/thing.Base\t",
		"embed\tRW context.Context\t",
		"ifacesig\tRW.Read func([]byte) (int, error)\t",
		"sig\tKeys[K comparable, V any] func(Map[K, V]) []K\t",
		"sig\tMap[K, V].Len func() int\t",
		"sig\tPair func() (int, int)\t",
		"constval\tA untyped rune = 97\t",
		"constval\tB untyped float = 3/2\t",
		"constval\tC untyped complex = (0 + 2i)\t",
		"constval\tD untyped string = \"st\"\t",
		"constval\tE int = 2\t",
		"constval\tF untyped bool = true\t",
		"constval\tG uint8 = 255\t",
		"constval\tH time.Duration = 2000000000\t",
		"constval\tI untyped int = -2\t",
		"constval\tJ untyped int = 3\t",
		"constval\tK untyped int = 10\t",
		"constval\tL untyped int = 11\t",
		"constval\tL2 untyped bool = false\t",
		"constval\tN float64 = 3\t",
		"constval\tO complex128 = (1 + 0i)\t",
		"constval\tP string = \"A\"\t",
		"constval\tQ untyped int = 8\t",
		"constval\tR uint16 = 16\t",
		"constval\tS Level = 7\t",
		"constval\tT untyped int = 2\t",
		"constval\tU byte = 1\t",
		"vartype\tV1 *example.com/m/internal/thing.Part\t",
		"vartype\tV2 int\t",
		"vartype\tV3 string\t",
		"vartype\tV4 *Ch\t",
		"vartype\tV5 Ch\t",
		"vartype\tV6 func(int) string\t",
		"vartype\tV8 *int\t",
		"vartype\tV9 []string\t",
		"vartype\tV10 []int\t",
		"vartype\tV11 int\t",
		"vartype\tV12 []int\t",
		"vartype\tV13 int64\t",
		"vartype\tV14 int\t",
		"vartype\tV15 func() *example.com/m/internal/thing.Part\t",
		"vartype\tV16 Ch\t",
		"vartype\tV17 rune\t",
		"vartype\tV18 int\t",
		"vartype\tV19 error\t",
		"vartype\tV20 Ch\t",
		"vartype\tV21 Map[string, int]\t",
		"vartype\tV22 func() (int, int)\t",
		"vartype\tV24 int\t",
		"vartype\tV25 error\t",
		"vartype\tV26 example.com/m/internal/thing.Part\t",
		"aliasof\tPart = example.com/m/internal/thing.Part\t",
		"field\tPart.ID string\t",
		"embed\tPart example.com/m/internal/thing.Base\t",
		"opaque\tPart\t",
		"sig\t(*Part).Name func() string\t",
		"field\tPart.Serial int\t",
		"sig\tPart.Tag func() string\t",
		"field\tPart.Deep *example.com/m/internal/thing.Deep\t",
		"field\tPart.Depth int\t",
		"sig\tPart.Dig func()\t",
		"field\tAgain.ID string\t",
		"embed\tIF example.com/m/internal/thing.Inner\t",
		"ifacesig\tIF.Get func() int\t",
		"ifacesig\tIF.Put func(int)\t",
		"underlying\tPL int\t",
		"aliasof\tDur = time.Duration\t",
		"field\tLocal.Grp (int)\t",
		"aliasof\tGen = example.com/m/internal/thing.Box[int]\t",
		"field\tGen.V T\t",
		"sig\t(*Gen).Get func() T\t",
		"aliasof\tFn = func(int) error\t",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("dump lacks %q", want)
		}
	}
	for _, absent := range []string{
		"Part.Shared",   // ambiguous at depth 1: Base.Shared and Other.Shared
		"Part.Serial s", // shadowed by Base.Serial
	} {
		if strings.Contains(got, absent) {
			t.Errorf("dump holds %q", absent)
		}
	}
}

// TestDumpRefusesWhatItCannotDescribe holds every declaration the describer
// cannot work out to an error naming it, never a silent gap.
func TestDumpRefusesWhatItCannotDescribe(t *testing.T) {
	const header = "package kit\n\nimport (\n\t\"errors\"\n\t\"example.org/ext\"\n\t\"example.com/m/internal/thing\"\n)\n\n"
	for _, tc := range []struct {
		name, src, want string
	}{
		{"call of a function literal", "var X = func() int { return 1 }()", "var X"},
		{"import with no source", "const X = ext.Y", "const X"},
		{"type with no source", "const X ext.T = 1", "const X"},
		{"constant cycle", "const X = Y\n\nconst Y = X", "const X"},
		{"division by zero", "const X = 1 / 0", "const X"},
		{"generic call", "func G[T any](v T) T { return v }\n\nvar X = G(1)", "var X"},
		{"array length not constant", "var n = 1\n\ntype T struct{ F [n]int }", "type T"},
		{"receive", "var X = <-make(chan int)", "var X"},
		{"keyed array literal", "var X = [...]int{0: 1}", "var X"},
		{"undefined constant", "const X = nothing", "const X"},
		{"unknown package", "const X = nosuch.Y", "const X"},
		{"missing constant", "const X = thing.Missing", "const X"},
		{"alias of a missing local type", "type A = Missing", "type A"},
		{"alias of a missing module type", "type A = thing.Missing", "type A"},
		{"values do not match names", "var X, Y = 1", "var X"},
		{"too few results", "var X, Y, Z = thing.Pair()", "var Z"},
		{"negative shift", "const X = 1 << -1", "const X"},
		{"shift of a fraction", "const X = 1.5 << 2", "const X"},
		{"truncated conversion", "const X uint8 = 1.5", "const X"},
		{"struct constant", "type S struct{}\n\nconst X S = 1", "const X"},
		{"missing imported type", "const X thing.Nope = 1", "const X"},
		{"iota outside a constant", "type T [iota]int", "type T"},
		{"missing imported function", "var X = errors.Missing()", "var X"},
		{"method result", "type W struct{}\n\nfunc (w *W) M() nosuch.T { return nil }", "method W.M"},
		{"function parameter", "func F(nosuch.T) {}", "func F"},
		{"field type", "type T struct{ F nosuch.T }", "type T"},
		{"declared var type", "var X nosuch.T", "var X"},
		{"self-referencing var", "var X = X", "var X"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := moduleTree(t, map[string]string{"pkg/kit/kit.go": header + tc.src + "\n", "internal/thing/thing.go": kitThing})
			_, err := Dump(filepath.Join(root, "pkg", "kit"))
			if !errors.Is(err, ErrUndescribed) {
				t.Fatalf("error %v, want %v", err, ErrUndescribed)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error does not name %q: %v", tc.want, err)
			}
		})
	}
}

func TestDumpRefusesAnUnparsableDependency(t *testing.T) {
	root := moduleTree(t, map[string]string{
		"pkg/kit/kit.go":          "package kit\n\nimport \"example.com/m/internal/thing\"\n\nconst X = thing.Max\n",
		"internal/thing/thing.go": "package thing\n\nconst Max = (\n",
	})
	if _, err := Dump(filepath.Join(root, "pkg", "kit")); !errors.Is(err, ErrParse) {
		t.Fatalf("error %v, want %v", err, ErrParse)
	}
}


// TestDumpConvertsIntegersToStringsAsGo checks string(x) of a constant
// integer: a valid code point gives its UTF-8 form, and any other value,
// however large, gives U+FFFD, as the Go spec has it. A value above 32 bits
// must not be cut down to a valid code point.
func TestDumpConvertsIntegersToStringsAsGo(t *testing.T) {
	for _, tc := range []struct {
		src, want string
	}{
		{"65", "A"},
		{"0x10FFFF", "\U0010FFFF"},
		{"0xD7FF", "\uD7FF"},
		{"0xE000", "\uE000"},
		{"-1", "\uFFFD"},
		{"0x110000", "\uFFFD"},
		{"0xD800", "\uFFFD"},
		{"0xDFFF", "\uFFFD"},
		{"1<<32 + 65", "\uFFFD"},
		{"1<<31 + 65", "\uFFFD"},
		{"1<<63 - 1", "\uFFFD"},
		{"1<<70 + 65", "\uFFFD"},
		{"-(1<<70)", "\uFFFD"},
	} {
		t.Run(tc.src, func(t *testing.T) {
			src := "package kit\n\nconst X = string(" + tc.src + ")\n"
			root := moduleTree(t, map[string]string{"pkg/kit/kit.go": src})
			entries, err := Dump(filepath.Join(root, "pkg", "kit"))
			if err != nil {
				t.Fatal(err)
			}
			want := "constval\tX string = " + strconv.Quote(tc.want) + "\t"
			if got := render(entries); !strings.Contains(got, want) {
				t.Fatalf("string(%s): want %q in\n%s", tc.src, want, got)
			}
		})
	}
}
