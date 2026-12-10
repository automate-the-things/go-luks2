package luks2

import (
	"fmt"

	"github.com/jeremyhahn/go-luks2/internal/areacipher"
	"github.com/jeremyhahn/go-luks2/internal/errs"
	"github.com/jeremyhahn/go-luks2/internal/fips"
)

// keyslotAreaChoice is the keyslot-area cipher and key size one keyslot write
// uses: the area.encryption spec, the transform it names and area.key_size in
// bytes.
type keyslotAreaChoice struct {
	spec      string
	transform areacipher.Transform
	keySize   int
}

// defaultCBCAreaKeyBytes is the area key of an AES-CBC keyslot area when the
// caller names no size: AES-256.
const defaultCBCAreaKeyBytes = 32

// resolveKeyslotArea resolves the caller's keyslot-area cipher spec and key
// size (bits), as cryptsetup's --keyslot-cipher and --keyslot-key-size.
//
// A zero spec is aes-xts-plain64. A zero size is, for an XTS area, the volume
// key's length when it keys AES-XTS and 512 bits otherwise (512 at the default
// volume key), and 256 bits for an AES-CBC area. A spec areacipher.Parse does
// not know is refused with ErrUnsupported; so is an AES-CBC area in FIPS mode,
// where only AES-XTS (SP 800-38E) wraps keyslots. A size the area cipher
// cannot use is refused with ErrInvalidArgument.
func resolveKeyslotArea(spec string, bits, volumeKeyBytes int, fipsMode fips.Mode) (keyslotAreaChoice, error) {
	if spec == "" {
		spec = areacipher.WriteSpec
	}
	t, ok := areacipher.Parse(spec)
	if !ok {
		return keyslotAreaChoice{}, &errs.Error{Kind: ErrUnsupported, Detail: fmt.Sprintf(
			"keyslot cipher %q is not supported; the supported keyslot ciphers are %v", spec, areacipher.Specs())}
	}
	if bool(fipsMode) && !t.XTS() {
		return keyslotAreaChoice{}, &errs.Error{Kind: ErrUnsupported, Detail: fmt.Sprintf(
			"keyslot cipher %q is not approved in FIPS 140-3 mode; use an aes-xts keyslot cipher", spec), Err: fips.ErrNotApproved}
	}

	var keySize int
	switch {
	case bits < 0 || bits%8 != 0:
		return keyslotAreaChoice{}, &errs.Error{Kind: ErrInvalidArgument, Detail: fmt.Sprintf(
			"keyslot key size of %d bits is not a whole number of bytes", bits)}
	case bits > 0:
		keySize = bits / 8
	case t.XTS():
		keySize = areacipher.WritableAreaKeySize(volumeKeyBytes)
	default:
		keySize = defaultCBCAreaKeyBytes
	}
	if err := t.ValidateKeySize(keySize); err != nil {
		return keyslotAreaChoice{}, &errs.Error{Kind: ErrInvalidArgument, Detail: fmt.Sprintf(
			"keyslot key size of %d bits cannot key %s", keySize*8, spec), Err: err}
	}
	return keyslotAreaChoice{spec: spec, transform: t.WithFIPS(fipsMode), keySize: keySize}, nil
}
