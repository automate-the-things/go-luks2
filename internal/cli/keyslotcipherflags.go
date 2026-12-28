package cli

import (
	"fmt"
	"strconv"

	"github.com/jeremyhahn/go-luks2/internal/areacipher"
)

// keyslotCipherFlagsHelp is the help text for the keyslot-area options,
// shared by create and addkey.
const keyslotCipherFlagsHelp = `  --keyslot-cipher <spec>         Cipher of the keyslot area, as cryptsetup's
                                  --keyslot-cipher. Default: ` + areacipher.WriteSpec + `
  --keyslot-key-size <bits>       Key size of the keyslot area. Default: the
                                  volume key's for XTS (512 if that is no
                                  XTS key size), 256 for CBC
`

// keyslotCipherFlags holds the keyslot-area options as text, so an explicit
// empty or zero value is refused rather than read as the default.
type keyslotCipherFlags struct {
	command string
	given   func(name string) bool
	cipher  *string
	keySize *string
}

func declareKeyslotCipherFlags(f *flags) *keyslotCipherFlags {
	return &keyslotCipherFlags{
		command: f.command,
		given:   f.Given,
		cipher:  f.String("keyslot-cipher", ""),
		keySize: f.String("keyslot-key-size", ""),
	}
}

// resolve returns the keyslot cipher spec and key size in bits; the zero
// values mean the library's defaults. A spec no keyslot can use, or a size
// that is not a whole number of bytes, is refused here, before any passphrase
// is asked for or anything is created; the library judges the size against
// the cipher and the FIPS mode.
func (f *keyslotCipherFlags) resolve() (string, int, error) {
	spec := *f.cipher
	if f.given("keyslot-cipher") {
		if _, ok := areacipher.Parse(spec); !ok {
			return "", 0, &UsageError{Command: f.command, Detail: fmt.Sprintf(
				"--keyslot-cipher %q is not supported; the supported keyslot ciphers are %s", spec, areacipher.Specs())}
		}
	}
	bits := 0
	if f.given("keyslot-key-size") {
		n, err := strconv.Atoi(*f.keySize)
		if err != nil || n <= 0 || n%8 != 0 {
			return "", 0, &UsageError{Command: f.command, Detail: fmt.Sprintf(
				"--keyslot-key-size requires a number of bits above zero and a multiple of 8, not %q", *f.keySize)}
		}
		bits = n
	}
	return spec, bits, nil
}
