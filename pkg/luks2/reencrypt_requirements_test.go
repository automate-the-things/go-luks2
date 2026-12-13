//go:build !integration

package luks2

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/header"
)

// TestReencryptRepairRefusesAnotherRequirement: a volume in reencryption
// whose current header copy also declares a requirement this package does
// not implement (inline-hw-tags) is not repaired. Only the run's own
// online-reencrypt requirement is exempt; the stale copy stays as it was.
func TestReencryptRepairRefusesAnotherRequirement(t *testing.T) {
	f := rotFixture(t, 512)
	v := rotOpen(t, f.path, reencTestSys())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := v.Reencrypt(ctx, rotUnlock(t, v), ReencryptParams{Keyslots: rotSlot0(t), Progress: func(ReencryptProgress) { cancel() }})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Reencrypt canceled after one zone: %v", err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}

	// The primary gains inline-hw-tags next to the reencryption flag, at a
	// higher sequence id: the secondary is now the stale copy.
	img, err := os.OpenFile(f.path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	hdr, m, err := header.ReadHeaderCopyFrom(img, header.PrimaryHeaderOffset)
	if err != nil {
		t.Fatal(err)
	}
	if _, in, err := m.ReencryptState(); err != nil || !in {
		t.Fatalf("the canceled run left no reencryption (%v)", err)
	}
	m.Config.Requirements.Mandatory = append(m.Config.Requirements.Mandatory, "inline-hw-tags")
	hdr.SequenceID++
	old := readFileBytes(t, f.path)
	jsonData, area, err := header.EncodeMetadataIgnoringRequirements(hdr, m)
	if err == nil {
		err = header.WriteEncodedHeader(img, hdr, jsonData, area, (*os.File).Sync)
	}
	if err == nil {
		// Only the primary moves on: the secondary keeps its older copy.
		_, err = img.WriteAt(old[area:2*area], int64(area))
	}
	if cerr := img.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatal(err)
	}
	before := readFileBytes(t, f.path)

	v = rotOpen(t, f.path, reencTestSys())
	_, err = v.ResumeReencrypt(context.Background(), txnPassphrase(t, conformancePassphrase), ReencryptParams{})
	if !errors.Is(err, header.ErrUnsupportedRequirement) && !errors.Is(err, ErrUnsupportedRequirement) {
		t.Fatalf("ResumeReencrypt over inline-hw-tags: %v, want ErrUnsupportedRequirement", err)
	}
	if !bytes.Equal(readFileBytes(t, f.path), before) {
		t.Fatal("a header declaring inline-hw-tags was written")
	}
}

func TestCheckRequirementsImplementedInReencryption(t *testing.T) {
	for _, tc := range []struct {
		mandatory []string
		ok        bool
	}{
		{nil, true},
		{[]string{"online-reencrypt-v2"}, true},
		{[]string{"online-reencrypt-v2", "inline-hw-tags"}, false},
		{[]string{"inline-hw-tags", "online-reencrypt-v2"}, false},
		{[]string{"online-reencrypt-v2", "online-reencrypt-v2"}, false},
		{[]string{"something-new"}, false},
	} {
		m := &header.Metadata{Config: &header.Config{Requirements: &header.Requirements{Mandatory: tc.mandatory}}}
		err := m.CheckRequirementsImplementedInReencryption()
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, header.ErrUnsupportedRequirement)) {
			t.Errorf("mandatory %q: %v, want ok=%v", tc.mandatory, err, tc.ok)
		}
	}
}
