//go:build ignore

// Command releaseimage writes the golden release volume that
// pkg/luks2/releaseimage_test.go opens. It runs from a worktree checked out
// at a released tag (`make release-images TAG=...`), so the image is written
// by that release's own code, and it uses only API every covered release
// exports: Open, (*Volume).Format, Unlock, AddKeyslot and SetToken.
//
// The volume is a small regular file formatted with PBKDF2-SHA256 and
// aes-xts-plain64 (a 256-bit key), so it opens in FIPS mode too, and the
// unused part of its keyslots area is zeroed so the image compresses:
//
//   - keyslot 0: the passphrase "release-image keyslot 0";
//   - keyslot 1: the passphrase "release-image keyslot 1", named by a
//     systemd-recovery token in token slot 0;
//   - label "release-image", subsystem "golden".
//
// The public API takes no caller UUID and exposes no data-segment I/O, so the
// UUID is whatever the release generated (recorded in the sidecar) and the
// test proves the recovered volume key through the header digest rather than
// a known plaintext sector.
//
// It prints the image as gzip, then base64 (76-column lines), to stdout.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	_ "crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
)

func main() {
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

	kdf := luks2.KDFParams{Type: luks2.KDFPBKDF2, Hash: crypto.SHA256, Iterations: iterations, IterTime: time.Millisecond}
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
