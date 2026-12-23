package luks2

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-enclave"
)

// Golden volumes written by earlier releases (make release-images, from
// test/tools/releaseimage/main.go). Each <tag>.img.gz.b64 is the volume the
// release formatted; <tag>.json is the header as that release wrote it.
const (
	releaseImageDir   = "testdata/releases"
	releaseImagePass0 = "release-image keyslot 0"
	releaseImagePass1 = "release-image keyslot 1"
)

// releaseImages lists the covered releases, newest first: the first entry
// is the previous release the upgrade test starts from. A release whose
// image cannot be produced keeps its entry with skip set to the reason.
var releaseImages = []struct {
	tag  string
	skip string
}{
	{tag: "v1.0.8-alpha"},
	{tag: "v1.0.3-rc.1"},
	{tag: "v1.0.3-alpha"},
}

type releaseSidecar struct {
	Tag        string          `json:"tag"`
	SourceRev  string          `json:"source_rev"`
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

// loadReleaseImage writes tag's golden volume into a fresh temporary
// directory and returns its path with the sidecar.
func loadReleaseImage(t *testing.T, tag string) (string, releaseSidecar) {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(releaseImageDir, tag+".img.gz.b64"))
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

	scText, err := os.ReadFile(filepath.Join(releaseImageDir, tag+".json"))
	if err != nil {
		t.Fatalf("read sidecar: %v", err)
	}
	var sc releaseSidecar
	if err := json.Unmarshal(scText, &sc); err != nil {
		t.Fatalf("decode sidecar: %v", err)
	}
	if sc.Tag != tag {
		t.Fatalf("sidecar names tag %q, want %q", sc.Tag, tag)
	}
	return path, sc
}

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

// TestReleaseImageOpens opens each golden volume an earlier release wrote,
// checks its header against what that release recorded, and unlocks both of
// its keyslots: Unlock verifies the recovered volume key against the
// header's digest, so a key that does not open the data segment fails here.
func TestReleaseImageOpens(t *testing.T) {
	for _, rel := range releaseImages {
		t.Run(rel.tag, func(t *testing.T) {
			if rel.skip != "" {
				t.Skip(rel.skip)
			}
			ctx := context.Background()
			path, sc := loadReleaseImage(t, rel.tag)
			v, err := Open(ctx, path, WithReadOnly())
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer func() { _ = v.Close() }()

			h, err := v.Header(ctx)
			if err != nil {
				t.Fatalf("Header: %v", err)
			}
			checkSidecar(t, h, sc)

			for slot, text := range []string{releaseImagePass0, releaseImagePass1} {
				key, err := v.UnlockKeyslot(ctx, slot, releasePass(t, text))
				if err != nil {
					t.Fatalf("UnlockKeyslot(%d): %v", slot, err)
				}
				if key.Keyslot() != slot || key.Size() != 32 {
					t.Errorf("keyslot %d: key from slot %d, %d bytes", slot, key.Keyslot(), key.Size())
				}
				key.Destroy()
			}
			key, err := v.Unlock(ctx, releasePass(t, releaseImagePass1))
			if err != nil {
				t.Fatalf("Unlock with the recovery-token keyslot's passphrase: %v", err)
			}
			key.Destroy()
		})
	}
}

// TestUpgradeFromPreviousRelease rewrites the previous release's volume with
// the current code (a keyslot, then a token) and checks that nothing the
// release wrote is lost: both header copies agree, the sequence id moved on,
// every old JSON member keeps its value but the ones the rewrite changes, and
// the old keyslots still unlock.
func TestUpgradeFromPreviousRelease(t *testing.T) {
	prev := releaseImages[0]
	if prev.skip != "" {
		t.Skip(prev.skip)
	}
	ctx := context.Background()
	path, sc := loadReleaseImage(t, prev.tag)

	v, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	key, err := v.UnlockKeyslot(ctx, 0, releasePass(t, releaseImagePass0))
	if err != nil {
		t.Fatalf("UnlockKeyslot(0): %v", err)
	}
	slot := 2
	kdf := KDFParams{Type: KDFPBKDF2, Hash: crypto.SHA256, Iterations: 600000}
	if _, err := v.AddKeyslot(ctx, key, releasePass(t, "upgrade keyslot 2"), KeyslotParams{Slot: &slot, KDF: kdf}); err != nil {
		t.Fatalf("AddKeyslot: %v", err)
	}
	key.Destroy()
	if err := v.SetToken(ctx, 1, Token{Type: "upgrade-test", Keyslots: []int{2}, Members: map[string]json.RawMessage{}}); err != nil {
		t.Fatalf("SetToken: %v", err)
	}
	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	v, err = Open(ctx, path, WithReadOnly())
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
	if got := jsonText(md["keyslots"].(map[string]any)["2"].(map[string]any)["type"]); got != `"luks2"` {
		t.Errorf("keyslot 2 type = %s", got)
	}
	if got := primary.Tokens()[1]; got.Type != "upgrade-test" || !slices.Equal(got.Keyslots, []int{2}) {
		t.Errorf("token 1 = %+v", got)
	}
	if got := jsonText(md["digests"].(map[string]any)["0"].(map[string]any)["keyslots"]); got != `["0","1","2"]` {
		t.Errorf("digest 0 keyslots = %s", got)
	}

	for slot, text := range []string{releaseImagePass0, releaseImagePass1, "upgrade keyslot 2"} {
		k, err := v.UnlockKeyslot(ctx, slot, releasePass(t, text))
		if err != nil {
			t.Fatalf("UnlockKeyslot(%d) after the upgrade: %v", slot, err)
		}
		k.Destroy()
	}
}
