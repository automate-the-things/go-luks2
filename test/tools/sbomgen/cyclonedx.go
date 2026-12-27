// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// The CycloneDX 1.6 values the documents use.
const (
	bomFormat       = "CycloneDX"
	specVersion     = "1.6"
	typeApplication = "application"
	typeLibrary     = "library"
	algSHA256       = "SHA-256"
)

// serialVersion is the UUID version of a serial number: 8, the one RFC 9562
// leaves to the application. Version 5 is SHA-1, which FIPS mode refuses.
const serialVersion = 8

// bom is a CycloneDX document. Its fields are the subset the SBOMs carry.
type bom struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber,omitempty"`
	Version      int          `json:"version"`
	Metadata     metadata     `json:"metadata"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies"`
}

// metadata names the subject. It holds no timestamp: one input gives one
// document.
type metadata struct {
	Component component `json:"component"`
}

type component struct {
	Type    string `json:"type"`
	BOMRef  string `json:"bom-ref"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Hashes  []hash `json:"hashes,omitempty"`
	PURL    string `json:"purl,omitempty"`
}

type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

// dependency lists what Ref depends on. CycloneDX reads a component without
// an entry as one whose dependencies are not known.
type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// newBOM returns the document of subject. direct are the bom-refs subject
// depends on. The order of components and direct does not matter.
func newBOM(subject component, components []component, direct []string) bom {
	components = slices.Clone(components)
	slices.SortFunc(components, func(a, b component) int { return strings.Compare(a.BOMRef, b.BOMRef) })
	direct = slices.Clone(direct)
	slices.Sort(direct)
	return bom{
		BOMFormat:    bomFormat,
		SpecVersion:  specVersion,
		Version:      1,
		Metadata:     metadata{Component: subject},
		Components:   components,
		Dependencies: []dependency{{Ref: subject.BOMRef, DependsOn: direct}},
	}
}

// encode returns the JSON of b under a serial number derived from the rest of
// its content.
func (b bom) encode() ([]byte, error) {
	b.SerialNumber = ""
	content, err := marshal(b)
	if err != nil {
		return nil, err
	}
	b.SerialNumber = uuid.NewHash(sha256.New(), uuid.Nil, content, serialVersion).URN()
	return marshal(b)
}

func marshal(b bom) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(b); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// goComponent returns the component of the Go module path at version. An
// empty version stands for source that has none.
func goComponent(path, version string) component {
	ref := packageURL(path, version)
	return component{Type: typeLibrary, BOMRef: ref, Name: path, Version: version, PURL: ref}
}

// packageURL returns the package URL of a Go module. The golang type takes
// its namespace and name in lower case; every part is percent-encoded.
func packageURL(path, version string) string {
	parts := strings.Split(strings.ToLower(path), "/")
	for i, p := range parts {
		parts[i] = url.QueryEscape(p)
	}
	purl := "pkg:golang/" + strings.Join(parts, "/")
	if version != "" {
		purl += "@" + url.QueryEscape(version)
	}
	return purl
}
