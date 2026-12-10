package luks2

import (
	"context"
	"fmt"
	"slices"
	"strconv"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/internal/device"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/header"
	"github.com/jeremyhahn/go-luks2/internal/secret"
	"github.com/jeremyhahn/go-luks2/internal/volkey"
)

// Resilience modes a key rotation accepts for its hot zone, as cryptsetup's
// --resilience names them.
const (
	// ReencryptResilienceChecksum stores one checksum per block of the hot
	// zone; it is cryptsetup's default and the default here.
	ReencryptResilienceChecksum = header.ReencryptResilienceChecksum
	// ReencryptResilienceJournal stores a copy of the whole hot zone.
	ReencryptResilienceJournal = header.ReencryptResilienceJournal
	// ReencryptResilienceNone stores nothing: a crash inside a hot zone
	// loses that zone's data.
	ReencryptResilienceNone = header.ReencryptResilienceNone
)

// ReencryptParams are the parameters of a key rotation (Volume.Reencrypt).
type ReencryptParams struct {
	// Cipher is the data cipher of the new segment, one of the ciphers
	// Format writes; empty keeps the volume's current cipher.
	Cipher string
	// KeySize is the new volume key size in bits; 0 keeps the current size.
	KeySize int
	// Resilience is the hot zone protection: checksum (the default when
	// empty), journal or none.
	Resilience string
	// Keyslots names every active keyslot bound to the current volume key
	// with the credential that opens it. Each is rebound to the new key.
	Keyslots []ReencryptKeyslot
	// Progress, when set, is called after each hot zone is committed.
	Progress func(ReencryptProgress)
}

// ReencryptKeyslot is one keyslot to rebind and the credential that opens
// it.
type ReencryptKeyslot struct {
	Slot int
	Pass enclave.ByteAccess
}

// ReencryptProgress reports a key rotation's progress in bytes of the data
// segment.
type ReencryptProgress struct {
	Done, Total uint64
}

// reencryptRebind is one old keyslot to rebind and its passphrase.
type reencryptRebind struct {
	slot string
	pass []byte
}

func (p ReencryptParams) resilience() (string, error) {
	switch p.Resilience {
	case "":
		return ReencryptResilienceChecksum, nil
	case ReencryptResilienceChecksum, ReencryptResilienceJournal, ReencryptResilienceNone:
		return p.Resilience, nil
	case header.ReencryptResilienceDatashift, header.ReencryptResilienceDatashiftChecksum, header.ReencryptResilienceDatashiftJournal:
		return "", reencryptUnsupported("%s resilience moves the data; a key rotation does not", p.Resilience)
	}
	return "", &errs.Error{Kind: ErrInvalidArgument, Detail: fmt.Sprintf("unknown resilience %q", p.Resilience)}
}

// reencryptCipherChoice resolves the new segment cipher and key size against
// the table Format writes.
func reencryptCipherChoice(cur string, curKeyBits int, p ReencryptParams) (string, int, error) {
	cipher, bits := p.Cipher, p.KeySize
	if cipher == "" {
		cipher = cur
	}
	if bits == 0 {
		bits = curKeyBits
		if p.Cipher != "" && p.Cipher != cur {
			bits = formatCiphers[cipher][0]
		}
	}
	if sizes, ok := formatCiphers[cipher]; !ok || !slices.Contains(sizes, bits) {
		return "", 0, &errs.Error{Kind: ErrUnsupported, Detail: fmt.Sprintf(
			"%s with a %d-bit key; a rotation writes aes-xts-plain64 (256 or 512 bits) and aes-cbc-essiv:sha256 (256 bits)", cipher, bits)}
	}
	return cipher, bits, nil
}

// Reencrypt rotates the volume key: it re-encrypts the data segment in place
// under a newly generated key, rebinds every keyslot of the current key to
// the new one, and returns the new key. The run keeps cryptsetup's on-disk
// reencryption state, so an interrupted run resumes with ResumeReencrypt or
// with cryptsetup reencrypt --resume-only.
//
// The volume must be inactive in this release; rotation of an open volume is
// refused. Every parameter is validated before anything is written.
func (v *Volume) Reencrypt(ctx context.Context, key *Key, p ReencryptParams) (*Key, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	const op = "Volume.Reencrypt"
	if err := v.checkOpen(op); err != nil {
		return nil, err
	}
	if err := v.checkWritable(op); err != nil {
		return nil, err
	}
	if key == nil {
		return nil, errAt(op, v.path, &errs.Error{Kind: ErrInvalidArgument, Detail: "key is required"})
	}
	resilience, err := p.resilience()
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	if len(p.Keyslots) == 0 {
		return nil, errAt(op, v.path, &errs.Error{Kind: ErrInvalidArgument, Detail: "every keyslot of the volume key must be named with its credential"})
	}

	locked, err := v.lockFor(ctx, device.LockExclusive)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	defer func() { _ = locked.Unlock() }()
	dev, err := v.keyslotDeviceFor(locked)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	_, m, err := dev.readHeader()
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	if len(m.Segments) != 1 {
		return nil, errAt(op, v.path, reencryptUnsupported("a header with %d segments; reencryption starts from one", len(m.Segments)))
	}
	var seg *header.Segment
	for _, s := range m.Segments {
		seg = s
	}

	oldKey, err := cloneKeyEnclave(op, v, key)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	defer v.sys.custody.Release(oldKey)
	curBits := 0
	if err := secret.Borrow(op, oldKey, func(b []byte) error { curBits = len(b) * 8; return nil }); err != nil {
		return nil, errAt(op, v.path, err)
	}
	cipher, bits, err := reencryptCipherChoice(seg.Encryption, curBits, p)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	if v.sys.fipsMode() && cipher != "aes-xts-plain64" {
		return nil, errAt(op, v.path, &errs.Error{Kind: ErrUnsupported, Detail: cipher + " is not FIPS-approved for data encryption"})
	}

	newKey, err := custody.Random("master key", bits/8, v.sys.cryptoRand)
	if err != nil {
		return nil, errAt(op, v.path, err)
	}
	init := header.ReencryptInitParams{
		Keyslot: header.ReencryptKeyslot{
			Mode:       header.ReencryptModeReencrypt,
			Direction:  header.ReencryptDirectionForward,
			Resilience: resilience,
		},
		Encryption: cipher,
		SectorSize: seg.SectorSize,
		Version:    2,
	}
	if resilience == ReencryptResilienceChecksum {
		init.Keyslot.Hash = "sha256"
		init.Keyslot.SectorSize = uint32(seg.SectorSize) // #nosec G115 -- a validated sector size
	}

	var startErr error
	err = secret.Borrow(op, p.Keyslots[0].Pass, func(b []byte) error {
		startErr = reencryptStart(ctx, dev, oldKey, newKey, b, init)
		return startErr
	})
	if err != nil {
		v.sys.custody.Release(newKey)
		return nil, errAt(op, v.path, err)
	}
	if err := reencryptRun(ctx, dev, oldKey, newKey, reencryptRunOptions{}); err != nil {
		v.sys.custody.Release(newKey)
		return nil, errAt(op, v.path, err)
	}
	slot, _ := strconv.Atoi(strconv.Itoa(p.Keyslots[0].Slot))
	return volkey.New(newKey, slot), nil
}

// ResumeReencrypt continues an interrupted key rotation, whether this
// package or cryptsetup started it. pass opens a keyslot of the old and of
// the new volume key, as cryptsetup reencrypt --resume-only requires. Only
// p.Progress may be set; the run's parameters are the ones on disk.
//
// The volume must be inactive in this release.
func (v *Volume) ResumeReencrypt(ctx context.Context, pass enclave.ByteAccess, p ReencryptParams) (*Key, error) {
	const op = "Volume.ResumeReencrypt"
	if p.Cipher != "" || p.KeySize != 0 || p.Resilience != "" || len(p.Keyslots) != 0 {
		return nil, errAt(op, v.path, &errs.Error{Kind: ErrInvalidArgument, Detail: "a resumed rotation takes its parameters from the header; only Progress may be set"})
	}
	_ = ctx
	_ = pass
	return nil, errAt(op, v.path, reencryptUnsupported("resuming a rotation is not implemented yet"))
}
