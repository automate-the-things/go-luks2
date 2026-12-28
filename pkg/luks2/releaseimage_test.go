// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package luks2

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/internal/fips"
)

// Golden volumes written by earlier releases (make release-images, from
// test/tools/releaseimage/main.go). Each <tag>.img.gz.b64 is the PBKDF2
// volume the release formatted and <tag>.json the header as that release
// wrote it; <tag>-argon2id.* is the release's Argon2id volume.
const (
	releaseImageDir          = "testdata/releases"
	releaseImagePass0        = "release-image keyslot 0"
	releaseImagePass1        = "release-image keyslot 1"
	releaseImageSize         = 17 << 20
	releaseImageLabel        = "release-image"
	releaseImageSubsys       = "golden"
	releaseImageIters        = 600000
	releaseArgon2Memory      = 65536
	releaseImageArgon2Suffix = "-argon2id"
)

// releaseImages lists the covered releases, newest first. The first entry is
// the baseline: the upgrade test starts from it and the writer check compares
// this tree's header with it. It moves when what this library writes
// changes, not on every tag (docs/public-surface-stability/architecture.md).
var releaseImages = []struct {
	tag      string
	argon2id bool // the release also has <tag>-argon2id.*
}{
	{tag: "v1.0.19-alpha", argon2id: true},
	{tag: "v1.0.8-alpha"},
	{tag: "v1.0.3-rc.1"},
	{tag: "v1.0.3-alpha"},
}

// baselineChange names one header member, per KDF of the baseline volume.
type baselineChange struct {
	kdf  KDFType
	path string // dotted JSON path, or header.label, header.subsystem, header.seqid
}

// writtenSinceBaseline records each change to the written header since the
// baseline, with a one-line reason. The pull request that changes what this
// library writes adds the entry; moving the baseline empties the list.
var writtenSinceBaseline = map[baselineChange]string{}

// releaseVolume is one golden volume file pair of a release.
type releaseVolume struct {
	tag  string
	stem string // file name without .img.gz.b64 or .json
	kdf  KDFType
}

func releaseVolumes(tag string, argon2id bool) []releaseVolume {
	out := []releaseVolume{{tag: tag, stem: tag, kdf: KDFPBKDF2}}
	if argon2id {
		out = append(out, releaseVolume{tag: tag, stem: tag + releaseImageArgon2Suffix, kdf: KDFArgon2id})
	}
	return out
}

func baselineVolumes() []releaseVolume {
	return releaseVolumes(releaseImages[0].tag, releaseImages[0].argon2id)
}

type releaseSidecar struct {
	Tag        string          `json:"tag"`
	SourceRev  string          `json:"source_rev"`
	Version    string          `json:"version"`
	UUID       string          `json:"uuid"`
	Label      string          `json:"label"`
	Subsystem  string          `json:"subsystem"`
	SequenceID uint64          `json:"seqid"`
	Keyslots   []string        `json:"keyslots"`
	Digests    []string        `json:"digests"`
	Segments   []string        `json:"segments"`
	TokenTypes []string        `json:"token_types"`
	Metadata   json.RawMessage `json:"metadata"`
}

// loadReleaseImage writes the golden volume rv into a fresh temporary
// directory and returns its path with the sidecar.
func loadReleaseImage(t *testing.T, rv releaseVolume) (string, releaseSidecar) {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(releaseImageDir, rv.stem+".img.gz.b64"))
	if err != nil {
		t.Fatalf("read image: %v", err)
	}
	gz, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(text), "\n", ""))
	if err != nil {
		t.Fatalf("decode image: %v", err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatalf("gunzip image: %v", err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip image: %v", err)
	}
	path := filepath.Join(t.TempDir(), "volume.img")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write image: %v", err)
	}
	return path, loadReleaseSidecar(t, rv)
}

func loadReleaseSidecar(t *testing.T, rv releaseVolume) releaseSidecar {
	t.Helper()
	scText, err := os.ReadFile(filepath.Join(releaseImageDir, rv.stem+".json"))
	if err != nil {
		t.Fatalf("read sidecar: %v", err)
	}
	var sc releaseSidecar
	if err := json.Unmarshal(scText, &sc); err != nil {
		t.Fatalf("decode sidecar: %v", err)
	}
	if sc.Tag != rv.tag {
		t.Fatalf("sidecar names tag %q, want %q", sc.Tag, rv.tag)
	}
	return sc
}

// releaseVolumeOptions opens an Argon2id volume with the default volumeSys
// and FIPS mode off, so the FIPS job runs it too; the refusal of Argon2id in
// FIPS mode is tested elsewhere.
func releaseVolumeOptions(kdf KDFType, opts ...Option) []Option {
	if kdf == KDFArgon2id {
		sys := defaultVolumeSys()
		sys.fipsMode = func() fips.Mode { return false }
		opts = append(opts, withTestSys(sys))
	}
	return opts
}

// releaseKDF is the KDF the generator uses for kdf.
func releaseKDF(kdf KDFType) KDFParams {
	if kdf == KDFArgon2id {
		return KDFParams{Type: KDFArgon2id, Time: 1, MemoryKiB: releaseArgon2Memory, Parallel: 1}
	}
	return KDFParams{Type: KDFPBKDF2, Hash: crypto.SHA256, Iterations: releaseImageIters, IterTime: time.Millisecond}
}

func releaseSlotPass(slot string) string { return "release-image keyslot " + slot }

func releasePass(t *testing.T, text string) enclave.ByteAccess {
	t.Helper()
	e, err := enclave.NewMemoryCopy([]byte(text))
	if err != nil {
		t.Fatalf("passphrase enclave: %v", err)
	}
	t.Cleanup(func() { _ = e.Destroy() })
	return e
}

func decodeJSON(t *testing.T, what string, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("decode %s: %v", what, err)
	}
	return m
}

func headerMetadata(t *testing.T, h *Header) map[string]any {
	t.Helper()
	b, err := h.MarshalJSON()
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	return decodeJSON(t, "header JSON", b)
}

// checkSidecar compares every fact the sidecar records with h.
func checkSidecar(t *testing.T, h *Header, sc releaseSidecar) {
	t.Helper()
	if got := h.UUID(); got != sc.UUID {
		t.Errorf("UUID = %q, sidecar %q", got, sc.UUID)
	}
	if got := h.Label(); got != sc.Label {
		t.Errorf("Label = %q, sidecar %q", got, sc.Label)
	}
	if got := h.Subsystem(); got != sc.Subsystem {
		t.Errorf("Subsystem = %q, sidecar %q", got, sc.Subsystem)
	}
	if got := h.SequenceID(); got != sc.SequenceID {
		t.Errorf("SequenceID = %d, sidecar %d", got, sc.SequenceID)
	}
	var slots []string
	for _, ks := range h.Keyslots() {
		slots = append(slots, strconv.Itoa(ks.ID))
	}
	sort.Strings(slots)
	if !slices.Equal(slots, sc.Keyslots) {
		t.Errorf("keyslots = %v, sidecar %v", slots, sc.Keyslots)
	}
	if got := len(h.Segments()); got != len(sc.Segments) {
		t.Errorf("%d segments, sidecar %v", got, sc.Segments)
	}
	tokens := h.Tokens()
	ids := make([]int, 0, len(tokens))
	for id := range tokens {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	var types []string
	for _, id := range ids {
		types = append(types, tokens[id].Type)
	}
	if !slices.Equal(types, sc.TokenTypes) {
		t.Errorf("token types = %v, sidecar %v", types, sc.TokenTypes)
	}
	md := headerMetadata(t, h)
	digests := make([]string, 0)
	if d, ok := md["digests"].(map[string]any); ok {
		for id := range d {
			digests = append(digests, id)
		}
	}
	sort.Strings(digests)
	if !slices.Equal(digests, sc.Digests) {
		t.Errorf("digests = %v, sidecar %v", digests, sc.Digests)
	}
	if want := decodeJSON(t, "sidecar metadata", sc.Metadata); !reflect.DeepEqual(md, want) {
		for _, d := range jsonSubsetDiff(want, md, "", nil) {
			t.Errorf("header JSON differs from the release's: %s", d)
		}
		for _, d := range jsonSubsetDiff(md, want, "", nil) {
			t.Errorf("header JSON as read now, against the release's (the release's side): %s", d)
		}
	}
}

// jsonSubsetDiff lists every member of old that is missing from cur or holds
// another value there, skipping the paths in changed (dotted, "" the root).
// Each entry is "<path>: <detail>".
func jsonSubsetDiff(old, cur any, path string, changed map[string]bool) []string {
	if changed[path] {
		return nil
	}
	om, ok := old.(map[string]any)
	if !ok {
		if !reflect.DeepEqual(old, cur) {
			return []string{path + ": was " + jsonText(old) + ", now " + jsonText(cur)}
		}
		return nil
	}
	cm, ok := cur.(map[string]any)
	if !ok {
		return []string{path + ": was an object, now " + jsonText(cur)}
	}
	var out []string
	keys := make([]string, 0, len(om))
	for k := range om {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p := k
		if path != "" {
			p = path + "." + k
		}
		cv, present := cm[k]
		if !present {
			if !changed[p] {
				out = append(out, p+": missing")
			}
			continue
		}
		out = append(out, jsonSubsetDiff(om[k], cv, p, changed)...)
	}
	return out
}

func jsonText(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "?"
	}
	return string(b)
}

// jsonMember reports whether the dotted path names a member of m.
func jsonMember(m map[string]any, path string) bool {
	var cur any = m
	for _, k := range strings.Split(path, ".") {
		obj, ok := cur.(map[string]any)
		if !ok {
			return false
		}
		if cur, ok = obj[k]; !ok {
			return false
		}
	}
	return true
}

// TestReleaseImageOpens opens every golden volume an earlier release wrote,
// checks its header against what that release recorded, and unlocks every
// keyslot the sidecar lists: Unlock verifies the recovered volume key against
// the header's digest, so a key that does not open the data segment fails
// here.
func TestReleaseImageOpens(t *testing.T) {
	for _, rel := range releaseImages {
		for _, rv := range releaseVolumes(rel.tag, rel.argon2id) {
			t.Run(rv.stem, func(t *testing.T) {
				ctx := context.Background()
				path, sc := loadReleaseImage(t, rv)
				v, err := Open(ctx, path, releaseVolumeOptions(rv.kdf, WithReadOnly())...)
				if err != nil {
					t.Fatalf("Open: %v", err)
				}
				defer func() { _ = v.Close() }()

				h, err := v.Header(ctx)
				if err != nil {
					t.Fatalf("Header: %v", err)
				}
				checkSidecar(t, h, sc)
				if len(sc.Keyslots) == 0 {
					t.Fatal("the sidecar lists no keyslot")
				}
				for _, id := range sc.Keyslots {
					slot, err := strconv.Atoi(id)
					if err != nil {
						t.Fatalf("sidecar keyslot %q: %v", id, err)
					}
					key, err := v.UnlockKeyslot(ctx, slot, releasePass(t, releaseSlotPass(id)))
					if err != nil {
						t.Fatalf("UnlockKeyslot(%d): %v", slot, err)
					}
					if key.Keyslot() != slot || key.Size() != 32 {
						t.Errorf("keyslot %d: key from slot %d, %d bytes", slot, key.Keyslot(), key.Size())
					}
					key.Destroy()
				}
				last := sc.Keyslots[len(sc.Keyslots)-1]
				key, err := v.Unlock(ctx, releasePass(t, releaseSlotPass(last)))
				if err != nil {
					t.Fatalf("Unlock with keyslot %s's passphrase: %v", last, err)
				}
				key.Destroy()
			})
		}
	}
}

// TestUpgradeFromPreviousRelease rewrites each baseline volume with the
// current code (a keyslot with the volume's KDF, then a token) and checks
// that nothing the release wrote is lost: both header copies agree, the
// sequence id moved on, every old JSON member keeps its value but the ones
// the rewrite changes, and the old and new keyslots unlock.
func TestUpgradeFromPreviousRelease(t *testing.T) {
	for _, rv := range baselineVolumes() {
		t.Run(rv.stem, func(t *testing.T) { upgradeReleaseVolume(t, rv) })
	}
}

func upgradeReleaseVolume(t *testing.T, rv releaseVolume) {
	ctx := context.Background()
	path, sc := loadReleaseImage(t, rv)

	v, err := Open(ctx, path, releaseVolumeOptions(rv.kdf)...)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	key, err := v.UnlockKeyslot(ctx, 0, releasePass(t, releaseImagePass0))
	if err != nil {
		t.Fatalf("UnlockKeyslot(0): %v", err)
	}
	slot := len(sc.Keyslots)
	newID := strconv.Itoa(slot)
	const newPass = "upgrade keyslot"
	kdf := releaseKDF(rv.kdf)
	kdf.IterTime = 0
	if _, err := v.AddKeyslot(ctx, key, releasePass(t, newPass), KeyslotParams{Slot: &slot, KDF: kdf}); err != nil {
		t.Fatalf("AddKeyslot: %v", err)
	}
	key.Destroy()
	const tokenID = 1
	if err := v.SetToken(ctx, tokenID, Token{Type: "upgrade-test", Keyslots: []int{slot}, Members: map[string]json.RawMessage{}}); err != nil {
		t.Fatalf("SetToken: %v", err)
	}
	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	v, err = Open(ctx, path, releaseVolumeOptions(rv.kdf, WithReadOnly())...)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = v.Close() }()
	primary, err := v.Header(ctx)
	if err != nil {
		t.Fatalf("Header: %v", err)
	}
	secondary, err := v.SecondaryHeader(ctx)
	if err != nil {
		t.Fatalf("SecondaryHeader: %v", err)
	}
	md := headerMetadata(t, primary)
	if !reflect.DeepEqual(md, headerMetadata(t, secondary)) || primary.SequenceID() != secondary.SequenceID() {
		t.Errorf("header copies differ: seqid %d and %d", primary.SequenceID(), secondary.SequenceID())
	}
	if primary.SequenceID() <= sc.SequenceID {
		t.Errorf("SequenceID = %d after the rewrite, release wrote %d", primary.SequenceID(), sc.SequenceID)
	}
	if primary.UUID() != sc.UUID || primary.Label() != sc.Label || primary.Subsystem() != sc.Subsystem {
		t.Errorf("identity changed: %q %q %q, release wrote %q %q %q",
			primary.UUID(), primary.Label(), primary.Subsystem(), sc.UUID, sc.Label, sc.Subsystem)
	}

	// The keyslot joins the digest's keyslot list; every other member the
	// release wrote must survive the rewrite unchanged.
	changed := map[string]bool{"digests.0.keyslots": true}
	for _, d := range jsonSubsetDiff(decodeJSON(t, "sidecar metadata", sc.Metadata), md, "", changed) {
		t.Errorf("the rewrite lost the release's header member %s", d)
	}
	newSlot, _ := md["keyslots"].(map[string]any)[newID].(map[string]any)
	if got := jsonText(newSlot["type"]); got != `"luks2"` {
		t.Errorf("keyslot %s type = %s", newID, got)
	}
	newKDF, _ := newSlot["kdf"].(map[string]any)
	if got := jsonText(newKDF["type"]); got != strconv.Quote(string(rv.kdf)) {
		t.Errorf("keyslot %s KDF type = %s, want %q", newID, got, rv.kdf)
	}
	if got := primary.Tokens()[tokenID]; got.Type != "upgrade-test" || !slices.Equal(got.Keyslots, []int{slot}) {
		t.Errorf("token %d = %+v", tokenID, got)
	}
	if got, want := jsonText(md["digests"].(map[string]any)["0"].(map[string]any)["keyslots"]), jsonText(append(slices.Clone(sc.Keyslots), newID)); got != want {
		t.Errorf("digest 0 keyslots = %s, want %s", got, want)
	}

	for _, id := range sc.Keyslots {
		n, _ := strconv.Atoi(id)
		k, err := v.UnlockKeyslot(ctx, n, releasePass(t, releaseSlotPass(id)))
		if err != nil {
			t.Fatalf("UnlockKeyslot(%d) after the upgrade: %v", n, err)
		}
		k.Destroy()
	}
	k, err := v.UnlockKeyslot(ctx, slot, releasePass(t, newPass))
	if err != nil {
		t.Fatalf("UnlockKeyslot(%d), the new keyslot: %v", slot, err)
	}
	k.Destroy()
}

// TestReleaseImageBaselineIsListedInFull holds releaseImages and the files
// in testdata/releases to each other: the baseline has both volumes, every
// entry has its files, and every file belongs to an entry.
func TestReleaseImageBaselineIsListedInFull(t *testing.T) {
	if !releaseImages[0].argon2id {
		t.Errorf("the baseline %s has no Argon2id volume", releaseImages[0].tag)
	}
	want := map[string]bool{}
	for _, rel := range releaseImages {
		for _, rv := range releaseVolumes(rel.tag, rel.argon2id) {
			want[rv.stem+".img.gz.b64"] = true
			want[rv.stem+".json"] = true
		}
	}
	entries, err := os.ReadDir(releaseImageDir)
	if err != nil {
		t.Fatalf("read %s: %v", releaseImageDir, err)
	}
	have := map[string]bool{}
	for _, e := range entries {
		have[e.Name()] = true
		if !want[e.Name()] {
			t.Errorf("%s/%s belongs to no entry of releaseImages", releaseImageDir, e.Name())
		}
	}
	for name := range want {
		if !have[name] {
			t.Errorf("releaseImages names %s, which %s lacks", name, releaseImageDir)
		}
	}
}

// writeBaselineVolume formats a fresh volume with this tree, with the calls
// and parameters test/tools/releaseimage/main.go uses for kdf, and returns
// its header.
func writeBaselineVolume(t *testing.T, kdf KDFType) *Header {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "volume.img")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, releaseImageSize); err != nil {
		t.Fatal(err)
	}
	params := releaseKDF(kdf)
	v, err := Open(ctx, path, releaseVolumeOptions(kdf)...)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = v.Close() }()
	p0 := releasePass(t, releaseImagePass0)
	if err := v.Format(ctx, p0, FormatParams{
		Cipher: "aes-xts-plain64", KeySize: 256, Hash: crypto.SHA256,
		Label: releaseImageLabel, Subsystem: releaseImageSubsys, KDF: params,
	}); err != nil {
		t.Fatalf("Format: %v", err)
	}
	key, err := v.Unlock(ctx, p0)
	if err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	defer key.Destroy()
	if kdf == KDFPBKDF2 {
		slot := 1
		if _, err := v.AddKeyslot(ctx, key, releasePass(t, releaseImagePass1), KeyslotParams{Slot: &slot, KDF: params}); err != nil {
			t.Fatalf("AddKeyslot: %v", err)
		}
		if err := v.SetToken(ctx, 0, Token{Type: "systemd-recovery", Keyslots: []int{1}, Members: map[string]json.RawMessage{}}); err != nil {
			t.Fatalf("SetToken: %v", err)
		}
	}
	h, err := v.Header(ctx)
	if err != nil {
		t.Fatalf("Header: %v", err)
	}
	return h
}

// baselineDiff is one difference between the header this tree writes and the
// baseline's.
type baselineDiff struct {
	baselineChange
	detail string
}

// writerDiffs lists how h, written by this tree, differs from the baseline
// sidecar sc, leaving out only the values that differ per volume.
func writerDiffs(t *testing.T, kdf KDFType, h *Header, sc releaseSidecar) []baselineDiff {
	t.Helper()
	var out []baselineDiff
	add := func(path, detail string) {
		out = append(out, baselineDiff{baselineChange{kdf, path}, detail})
	}
	if h.Label() != sc.Label {
		add("header.label", fmt.Sprintf("was %q, now %q", sc.Label, h.Label()))
	}
	if h.Subsystem() != sc.Subsystem {
		add("header.subsystem", fmt.Sprintf("was %q, now %q", sc.Subsystem, h.Subsystem()))
	}
	if h.SequenceID() != sc.SequenceID {
		add("header.seqid", fmt.Sprintf("was %d, now %d", sc.SequenceID, h.SequenceID()))
	}
	md := headerMetadata(t, h)
	want := decodeJSON(t, "sidecar metadata", sc.Metadata)
	perVolume := map[string]bool{"digests.0.salt": true, "digests.0.digest": true, "digests.0.iterations": true}
	for _, id := range sc.Keyslots {
		perVolume["keyslots."+id+".kdf.salt"] = true
	}
	for p := range perVolume {
		if !jsonMember(want, p) {
			add(p, "missing from the baseline")
		}
		if !jsonMember(md, p) {
			add(p, "missing from this tree's header")
		}
	}
	split := func(d, side string) {
		path, detail, _ := strings.Cut(d, ": ")
		add(path, side+detail)
	}
	for _, d := range jsonSubsetDiff(want, md, "", perVolume) {
		split(d, "")
	}
	for _, d := range jsonSubsetDiff(md, want, "", perVolume) {
		split(d, "the baseline's side, against this tree's: ")
	}
	return out
}

// baselineProblems decides the baseline rule: every difference is recorded,
// every record still differs, and a record exists only while VERSION is the
// baseline release's.
func baselineProblems(diffs []baselineDiff, recorded map[baselineChange]string, baselineVersion, currentVersion string) []string {
	var out []string
	seen := map[baselineChange]bool{}
	for _, d := range diffs {
		seen[d.baselineChange] = true
		if _, ok := recorded[d.baselineChange]; !ok {
			out = append(out, fmt.Sprintf("%s %s: %s; this tree writes another header than the baseline did: "+
				"if the change is meant, record it in writtenSinceBaseline as {%q, %q}: \"<one-line reason>\"",
				d.kdf, d.path, d.detail, d.kdf, d.path))
		}
	}
	var stale []string
	for c := range recorded {
		if !seen[c] {
			stale = append(stale, fmt.Sprintf("writtenSinceBaseline records %s %s, which no longer differs from the baseline: remove the entry", c.kdf, c.path))
		}
	}
	sort.Strings(stale)
	out = append(out, stale...)
	if len(recorded) > 0 && baselineVersion != currentVersion {
		out = append(out, fmt.Sprintf("writtenSinceBaseline is not empty, but VERSION is %q and the baseline's %q: "+
			"move the baseline to a released tag that contains the recorded changes (make release-images) and empty the list",
			currentVersion, baselineVersion))
	}
	return out
}

// TestReleaseImageBaselineWriter checks that this tree writes the header the
// baseline release wrote, for both KDFs, but for what writtenSinceBaseline
// records.
func TestReleaseImageBaselineWriter(t *testing.T) {
	version, err := os.ReadFile(filepath.Join("..", "..", "VERSION"))
	if err != nil {
		t.Fatalf("read VERSION: %v", err)
	}
	var diffs []baselineDiff
	var baselineVersion string
	for i, rv := range baselineVolumes() {
		sc := loadReleaseSidecar(t, rv)
		if i == 0 {
			baselineVersion = sc.Version
		}
		if sc.Version == "" {
			t.Errorf("%s.json records no version", rv.stem)
		}
		diffs = append(diffs, writerDiffs(t, rv.kdf, writeBaselineVolume(t, rv.kdf), sc)...)
	}
	for _, p := range baselineProblems(diffs, writtenSinceBaseline, baselineVersion, strings.TrimSpace(string(version))) {
		t.Error(p)
	}
}

// TestReleaseImageBaselineRule drives each refusal of baselineProblems.
func TestReleaseImageBaselineRule(t *testing.T) {
	change := baselineChange{KDFArgon2id, "config.keyslots_size"}
	diff := baselineDiff{change, `was "16744448", now "1"`}
	recorded := map[baselineChange]string{change: "the keyslots area shrinks"}
	tests := []struct {
		name     string
		diffs    []baselineDiff
		recorded map[baselineChange]string
		current  string
		want     string // a substring of the only problem; "" none
	}{
		{"no difference", nil, nil, "1.0.0", ""},
		{"no difference, VERSION moved on", nil, nil, "1.1.0", ""},
		{"recorded, same version", []baselineDiff{diff}, recorded, "1.0.0", ""},
		{"unrecorded", []baselineDiff{diff}, nil, "1.0.0", "record it in writtenSinceBaseline"},
		{"stale entry", nil, recorded, "1.0.0", "no longer differs"},
		{"recorded, another version", []baselineDiff{diff}, recorded, "1.1.0", "move the baseline"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := baselineProblems(tt.diffs, tt.recorded, "1.0.0", tt.current)
			if tt.want == "" {
				if len(got) != 0 {
					t.Fatalf("problems %q, want none", got)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0], tt.want) {
				t.Fatalf("problems %q, want one containing %q", got, tt.want)
			}
		})
	}
}
