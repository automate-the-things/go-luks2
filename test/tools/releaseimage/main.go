//go:build ignore

// Command releaseimage writes the golden release volume that
// pkg/luks2/releaseimage_test.go opens. It runs from a worktree checked out
// at a released tag (`make release-images TAG=...`), so the image is written
// by that release's own code, and it uses only API every covered release
// exports: Open, (*Volume).Format, Unlock, AddKeyslot, SetToken and Close.
//
// With -kdf pbkdf2 (the default) the volume is a small regular file
// formatted with PBKDF2-SHA256 and aes-xts-plain64 (a 256-bit key), so it
// opens in FIPS mode too:
//
//   - keyslot 0: the passphrase "release-image keyslot 0";
//   - keyslot 1: the passphrase "release-image keyslot 1", named by a
//     systemd-recovery token in token slot 0;
//   - label "release-image", subsystem "golden".
//
// With -kdf argon2id the volume has keyslot 0 only, derived with Argon2id at
// Time 1, MemoryKiB 65536, Parallel 1 (the lowest memory the package
// writes), and no token; label, subsystem and cipher are the same.
//
// In both, the unused part of the keyslots area is zeroed so the image
// compresses.
//
// The sidecar records the trimmed VERSION file of the working directory,
// which is the release's worktree. With -sidecar, a VERSION file that cannot be
// read is an error.
//
// The public API takes no caller UUID and exposes no data-segment I/O, so the
// UUID is whatever the release generated (recorded in the sidecar) and the
// test proves the recovered volume key through the header digest rather than
// a known plaintext sector.
//
// It prints the image as gzip, then base64 (76-column lines), to stdout, and
// with -sidecar writes the <tag>.json of expected header facts, read straight
// from the bytes the release wrote.
//
// Module cache: when a release's go.mod names a dependency version the
// offline cache lacks, the release-images target requires this tree's
// direct-dependency versions inside the worktree only (golang.org/x/crypto,
// golang.org/x/sys, go-enclave and the rest of go.mod's direct requires). The
// format code is the release's own; only the libraries under it move.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	_ "crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
)

const (
	imageSize  = 17 << 20 // 16 MiB header and keyslot areas, then data
	pass0      = "release-image keyslot 0"
	pass1      = "release-image keyslot 1"
	label      = "release-image"
	subsystem  = "golden"
	iterations = 600000 // the PBKDF2-SHA256 floor

	argon2Time      = 1
	argon2MemoryKiB = 65536 // the lowest memory the package writes
	argon2Parallel  = 1
)

var (
	tagName     = flag.String("tag", "", "release tag the image is written by (sidecar only)")
	sourceRev   = flag.String("rev", "", "commit the release's code was checked out at (sidecar only)")
	sidecarPath = flag.String("sidecar", "", "write the expected header facts to this JSON file")
	kdfName     = flag.String("kdf", "pbkdf2", "keyslot KDF: pbkdf2 (two keyslots and a token) or argon2id (one keyslot)")
)

// Sidecar is the <tag>.json next to an image: the binary-header fields and
// the JSON metadata as the release wrote them. Only the whitespace of the
// metadata differs.
type Sidecar struct {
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

func main() {
	flag.Parse()
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "releaseimage:", err)
		os.Exit(1)
	}
}

func run() error {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "releaseimage")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "volume.img")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		return err
	}
	if err := os.Truncate(path, imageSize); err != nil {
		return err
	}

	var kdf luks2.KDFParams
	switch *kdfName {
	case "pbkdf2":
		kdf = luks2.KDFParams{Type: luks2.KDFPBKDF2, Hash: crypto.SHA256, Iterations: iterations, IterTime: time.Millisecond}
	case "argon2id":
		kdf = luks2.KDFParams{Type: luks2.KDFArgon2id, Time: argon2Time, MemoryKiB: argon2MemoryKiB, Parallel: argon2Parallel}
	default:
		return fmt.Errorf("-kdf %q: want pbkdf2 or argon2id", *kdfName)
	}
	v, err := luks2.Open(ctx, path)
	if err != nil {
		return err
	}
	p0, err := enclave.NewMemoryCopy([]byte(pass0))
	if err != nil {
		return err
	}
	if err := v.Format(ctx, p0, luks2.FormatParams{
		Cipher: "aes-xts-plain64", KeySize: 256, Hash: crypto.SHA256,
		Label: label, Subsystem: subsystem, KDF: kdf,
	}); err != nil {
		return err
	}
	key, err := v.Unlock(ctx, p0)
	if err != nil {
		return err
	}
	if *kdfName == "pbkdf2" {
		p1, err := enclave.NewMemoryCopy([]byte(pass1))
		if err != nil {
			return err
		}
		slot := 1
		if _, err := v.AddKeyslot(ctx, key, p1, luks2.KeyslotParams{Slot: &slot, KDF: kdf}); err != nil {
			return err
		}
		if err := v.SetToken(ctx, 0, luks2.Token{
			Type: "systemd-recovery", Keyslots: []int{1},
			Members: map[string]json.RawMessage{},
		}); err != nil {
			return err
		}
	}
	if err := v.Close(); err != nil {
		return err
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := zeroUnusedKeyslotArea(raw); err != nil {
		return err
	}
	if *sidecarPath != "" {
		if err := writeSidecar(*sidecarPath, raw); err != nil {
			return err
		}
	}
	var gz bytes.Buffer
	zw, err := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	if err != nil {
		return err
	}
	if _, err := zw.Write(raw); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	enc := base64.StdEncoding.EncodeToString(gz.Bytes())
	for len(enc) > 76 {
		fmt.Println(enc[:76])
		enc = enc[76:]
	}
	fmt.Println(enc)
	return nil
}

// zeroUnusedKeyslotArea zeroes the keyslots area outside the areas the
// keyslots name. Format fills the whole area with random bytes, which no read
// ever touches but which would not compress; zeroed, the image stays small.
func zeroUnusedKeyslotArea(raw []byte) error {
	const jsonStart = 4096
	end := bytes.IndexByte(raw[jsonStart:], 0)
	if end < 0 {
		return fmt.Errorf("no JSON terminator in the primary header")
	}
	var md struct {
		Keyslots map[string]struct {
			Area struct {
				Offset string `json:"offset"`
				Size   string `json:"size"`
			} `json:"area"`
		} `json:"keyslots"`
		Config struct {
			KeyslotsSize string `json:"keyslots_size"`
			JSONSize     string `json:"json_size"`
		} `json:"config"`
	}
	if err := json.Unmarshal(raw[jsonStart:jsonStart+end], &md); err != nil {
		return err
	}
	var jsonSize, keyslotsSize int64
	if _, err := fmt.Sscan(md.Config.JSONSize, &jsonSize); err != nil {
		return err
	}
	if _, err := fmt.Sscan(md.Config.KeyslotsSize, &keyslotsSize); err != nil {
		return err
	}
	areaStart := 2 * (jsonSize + jsonStart)
	used := make([]bool, len(raw))
	for id, ks := range md.Keyslots {
		var off, size int64
		if _, err := fmt.Sscan(ks.Area.Offset, &off); err != nil {
			return fmt.Errorf("keyslot %s offset: %w", id, err)
		}
		if _, err := fmt.Sscan(ks.Area.Size, &size); err != nil {
			return fmt.Errorf("keyslot %s size: %w", id, err)
		}
		for i := off; i < off+size; i++ {
			used[i] = true
		}
	}
	for i := areaStart; i < areaStart+keyslotsSize && i < int64(len(raw)); i++ {
		if !used[i] {
			raw[i] = 0
		}
	}
	return nil
}

// writeSidecar records the primary header of raw: the binary fields at their
// LUKS2 offsets and the JSON area up to its terminating NUL, with its whitespace
// reformatted.
func writeSidecar(path string, raw []byte) error {
	const jsonStart = 4096
	field := func(off, n int) string {
		b := raw[off : off+n]
		if i := bytes.IndexByte(b, 0); i >= 0 {
			b = b[:i]
		}
		return string(b)
	}
	end := bytes.IndexByte(raw[jsonStart:], 0)
	if end < 0 {
		return fmt.Errorf("no JSON terminator in the primary header")
	}
	metadata := raw[jsonStart : jsonStart+end]
	var md struct {
		Keyslots map[string]json.RawMessage `json:"keyslots"`
		Digests  map[string]json.RawMessage `json:"digests"`
		Segments map[string]json.RawMessage `json:"segments"`
		Tokens   map[string]struct {
			Type string `json:"type"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(metadata, &md); err != nil {
		return err
	}
	keys := func(m map[string]json.RawMessage) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	var tokenIDs []string
	for id := range md.Tokens {
		tokenIDs = append(tokenIDs, id)
	}
	sort.Strings(tokenIDs)
	types := make([]string, 0, len(tokenIDs))
	for _, id := range tokenIDs {
		types = append(types, md.Tokens[id].Type)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, metadata); err != nil {
		return err
	}
	version, err := os.ReadFile("VERSION")
	if err != nil {
		return fmt.Errorf("read the release's VERSION: %w", err)
	}
	sc := Sidecar{
		Tag:        *tagName,
		SourceRev:  *sourceRev,
		Version:    strings.TrimSpace(string(version)),
		UUID:       field(168, 40),
		Label:      field(24, 48),
		Subsystem:  field(208, 48),
		SequenceID: binary.BigEndian.Uint64(raw[16:24]),
		Keyslots:   keys(md.Keyslots),
		Digests:    keys(md.Digests),
		Segments:   keys(md.Segments),
		TokenTypes: types,
		Metadata:   compact.Bytes(),
	}
	out, err := json.MarshalIndent(sc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(out, '\n'), 0o644)
}
