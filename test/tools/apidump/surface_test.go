// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// surfaceSource is the widget package the surface tests list.
const surfaceSource = `package widget

type Widget struct{ A, B int }

func New() *Widget { return nil }

func (w *Widget) Spin() {}
`

// surfaceListing is the listing of surfaceSource as Dump writes it.
const surfaceListing = "field\tWidget.A int\twidget.go\n" +
	"field\tWidget.B int\twidget.go\n" +
	"fields\tWidget{A,B}\twidget.go\n" +
	"func\tNew\twidget.go\n" +
	"method\tWidget.Spin\twidget.go\n" +
	"sig\t(*Widget).Spin func()\twidget.go\n" +
	"sig\tNew func() *Widget\twidget.go\n" +
	"type\tWidget\twidget.go\n"

// surfaceTree writes the packages (name -> file -> source) under a package
// root and the listings (file name -> content) under a listing directory.
func surfaceTree(t *testing.T, pkgs map[string]map[string]string, listings map[string]string) (listingDir, pkgRoot string) {
	t.Helper()
	root := t.TempDir()
	pkgRoot = filepath.Join(root, "pkg")
	listingDir = filepath.Join(root, "surface")
	if err := os.MkdirAll(listingDir, 0o750); err != nil {
		t.Fatal(err)
	}
	for pkg, files := range pkgs {
		dir := filepath.Join(pkgRoot, pkg)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		for name, src := range files {
			writeFile(t, dir, name, src)
		}
	}
	for name, content := range listings {
		writeFile(t, listingDir, name, content)
	}
	return listingDir, pkgRoot
}

func checkSurfaceTree(t *testing.T, listingDir, pkgRoot string) error {
	t.Helper()
	listings, err := ReadSurface(listingDir)
	if err != nil {
		t.Fatal(err)
	}
	apis, err := DumpTree(pkgRoot)
	if err != nil {
		t.Fatal(err)
	}
	return CheckSurface(apis, listings)
}

func TestCheckSurface(t *testing.T) {
	widget := map[string]map[string]string{"widget": {"widget.go": surfaceSource}}
	for _, tc := range []struct {
		name     string
		pkgs     map[string]map[string]string
		listings map[string]string
		want     []string // substrings of the error; none means the check passes
	}{
		{
			name:     "exact match",
			pkgs:     widget,
			listings: map[string]string{"widget.tsv": surfaceListing},
		},
		{
			name: "moved declaration",
			pkgs: map[string]map[string]string{"widget": {
				"widget.go": "package widget\n\ntype Widget struct{ A, B int }\n\nfunc (w *Widget) Spin() {}\n",
				"new.go":    "package widget\n\nfunc New() *Widget { return nil }\n",
			}},
			listings: map[string]string{"widget.tsv": surfaceListing},
		},
		{
			name:     "removed export",
			pkgs:     map[string]map[string]string{"widget": {"widget.go": strings.Replace(surfaceSource, "func New()", "func newWidget()", 1)}},
			listings: map[string]string{"widget.tsv": surfaceListing},
			want:     []string{"removed (incompatible): widget: func\tNew\twidget.go"},
		},
		{
			name:     "added export",
			pkgs:     map[string]map[string]string{"widget": {"widget.go": surfaceSource + "\nfunc Reset() {}\n"}},
			listings: map[string]string{"widget.tsv": surfaceListing},
			want:     []string{"added (record it: make api-baseline): widget: func\tReset\twidget.go"},
		},
		{
			name:     "removed struct field",
			pkgs:     map[string]map[string]string{"widget": {"widget.go": strings.Replace(surfaceSource, "A, B int", "A int", 1)}},
			listings: map[string]string{"widget.tsv": surfaceListing},
			want: []string{
				"removed (incompatible): widget: fields\tWidget{A,B}",
				"added (record it: make api-baseline): widget: fields\tWidget{A}",
			},
		},
		{
			name: "missing listing",
			pkgs: map[string]map[string]string{
				"widget": {"widget.go": surfaceSource},
				"gadget": {"gadget.go": "package gadget\n\nfunc Go() {}\n"},
			},
			listings: map[string]string{"widget.tsv": surfaceListing},
			want:     []string{"no listing gadget.tsv (record it: make api-baseline): gadget"},
		},
		{
			name:     "stale listing",
			pkgs:     widget,
			listings: map[string]string{"widget.tsv": surfaceListing, "gone.tsv": "func\tGo\tgone.go\n"},
			want:     []string{"listing names no package (remove it): gone.tsv"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listingDir, pkgRoot := surfaceTree(t, tc.pkgs, tc.listings)
			err := checkSurfaceTree(t, listingDir, pkgRoot)
			if len(tc.want) == 0 {
				if err != nil {
					t.Fatalf("check failed: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrSurfaceChanged) {
				t.Fatalf("error %v, want %v", err, ErrSurfaceChanged)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error does not contain %q:\n%v", want, err)
				}
			}
		})
	}
}

func TestListingNameFlattensNestedPackages(t *testing.T) {
	for pkg, want := range map[string]string{"luks2": "luks2.tsv", "a/b": "a-b.tsv"} {
		if got := ListingName(pkg); got != want {
			t.Errorf("ListingName(%q) = %q, want %q", pkg, got, want)
		}
	}
}

func TestReadSurfaceSkipsOtherFilesAndRefusesBadListings(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "widget.tsv", surfaceListing)
	writeFile(t, dir, "README.md", "not a listing\n")
	if err := os.Mkdir(filepath.Join(dir, "sub.tsv"), 0o750); err != nil {
		t.Fatal(err)
	}
	listings, err := ReadSurface(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(listings) != 1 || len(listings["widget.tsv"]) != 8 {
		t.Fatalf("listings = %v, want widget.tsv with 8 lines", listings)
	}
	writeFile(t, dir, "bad.tsv", "junk\n")
	if _, err := ReadSurface(dir); !errors.Is(err, ErrMalformed) {
		t.Fatalf("error %v, want %v", err, ErrMalformed)
	}
	if _, err := ReadSurface(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing listing directory read without error")
	}
}

// TestSurfaceBaselinesMatchTheTree holds the exported API of every pkg/
// package to its listing in surface/, so go test fails on the same change
// make api-diff fails on.
func TestSurfaceBaselinesMatchTheTree(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"surface", "surface", "../../../pkg"}, &out, &out); code != 0 {
		t.Fatalf("surface check failed:\n%s", out.String())
	}
}
