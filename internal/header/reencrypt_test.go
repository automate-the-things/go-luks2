package header

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-luks2/internal/errs"
)

// Mid-reencryption metadata exactly as cryptsetup 2.7 writes it: each is the
// JSON area of a 64 MiB image after `cryptsetup reencrypt --init-only`, dumped
// with `luksDump --dump-json-metadata` and compacted. Salts and digests are
// random values of those throwaway images.
const (
	// reencrypt, checksum resilience, forward (the default).
	reencryptChecksumForward = `{"keyslots":{"0":{"type":"luks2","key_size":64,"af":{"type":"luks1","stripes":4000,"hash":"sha256"},"area":{"type":"raw","offset":"32768","size":"258048","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"i+DFPN69a5EJr67MQC5tNLgapuS3pEONOAkekOaRRp0="}},"1":{"type":"luks2","key_size":64,"af":{"type":"luks1","stripes":4000,"hash":"sha256"},"area":{"type":"raw","offset":"290816","size":"258048","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"5C+z63Dv26eMUsjtPuTzVo8JvYjNPar1yC0nNtpj1i8="}},"2":{"area":{"offset":"548864","size":"16228352","type":"checksum","hash":"sha256","sector_size":4096},"type":"reencrypt","key_size":1,"mode":"reencrypt","direction":"forward","priority":0}},"tokens":{},"segments":{"0":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096},"1":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,"flags":["backup-previous"]},"2":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,"flags":["backup-final"]}},"digests":{"0":{"type":"pbkdf2","keyslots":["0"],"segments":["0","1"],"hash":"sha256","iterations":1000,"salt":"KO6tCfWRJ/2W9eK4Ngj/VGmd3SbpQvqjyFCDedkpTq4=","digest":"ExCqeXmNWVG38RpPqYigiVXoOOgIZAoL4XgS7qpAAD0="},"1":{"type":"pbkdf2","keyslots":["1"],"segments":["2"],"hash":"sha256","iterations":1000,"salt":"Yp1vU4CPgxoyJE2Z6CXL+KrFBUR6SdBSoyp4V+TCsJI=","digest":"udrac8CcKU0xfGdvdfWy5ubEzWFZnNbBH/LfPs6NEoc="},"2":{"type":"pbkdf2","keyslots":["2"],"segments":[],"hash":"sha256","iterations":1000,"salt":"hbMg/+gZ02vOZ6aHTJVvdRPvuYA3AhX+y0g+B7yzqgQ=","digest":"FB66GMciCt8oRHsisCiyoC5Kk7Xs4lT6+DiqWvbZHp8="}},"config":{"json_size":"12288","keyslots_size":"16744448","requirements":{"mandatory":["online-reencrypt-v2"]}}}`

	// reencrypt, journal resilience, forward.
	reencryptJournalForward = `{"keyslots":{"0":{"type":"luks2","key_size":64,"af":{"type":"luks1","stripes":4000,"hash":"sha256"},"area":{"type":"raw","offset":"32768","size":"258048","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"Az3KfeFYDvj3GHHf4MoNxjxbZShqySivkaK2RldAQ6I="}},"1":{"type":"luks2","key_size":64,"af":{"type":"luks1","stripes":4000,"hash":"sha256"},"area":{"type":"raw","offset":"290816","size":"258048","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"5QSMk/T8hIdEXx5I7Fb9dt8szkhP57JehYu7/8TvYos="}},"2":{"area":{"offset":"548864","size":"16228352","type":"journal"},"type":"reencrypt","key_size":1,"mode":"reencrypt","direction":"forward","priority":0}},"tokens":{},"segments":{"0":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096},"1":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,"flags":["backup-previous"]},"2":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,"flags":["backup-final"]}},"digests":{"0":{"type":"pbkdf2","keyslots":["0"],"segments":["0","1"],"hash":"sha256","iterations":1000,"salt":"qhcEK6SL6tpvmHPaTIRz65pg+56PiLJvQc6JGiWGjKc=","digest":"Z+3vB+j/pOQedfgXgnaZq8DOXaMi0kYPCubklVIhoX8="},"1":{"type":"pbkdf2","keyslots":["1"],"segments":["2"],"hash":"sha256","iterations":1000,"salt":"/GJeoJ902x9lk15vNEwuBMe/GroCuEbo0dIXlT0KYJA=","digest":"kQj8VO8HkPYpPyZDXAMWuriG1RMlyvI374c6/M/0nYk="},"2":{"type":"pbkdf2","keyslots":["2"],"segments":[],"hash":"sha256","iterations":1000,"salt":"apvuOkkg7V7kItaWU0aglrTUVxOi5M4EPg1uZCm/8dA=","digest":"4LzqNScwsaC4xFqxF4OL0XwOqEqL0TuYR0zA6hRO4/U="}},"config":{"json_size":"12288","keyslots_size":"16744448","requirements":{"mandatory":["online-reencrypt-v2"]}}}`

	// reencrypt with --reduce-device-size: datashift resilience, backward.
	reencryptDatashiftBackward = `{"keyslots":{"0":{"type":"luks2","key_size":64,"af":{"type":"luks1","stripes":4000,"hash":"sha256"},"area":{"type":"raw","offset":"32768","size":"258048","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"Vtvcg1gl46WBv5p8QXZnsjSEyoRtyslPpWymzeHIdBY="}},"1":{"type":"luks2","key_size":64,"af":{"type":"luks1","stripes":4000,"hash":"sha256"},"area":{"type":"raw","offset":"290816","size":"258048","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"pNsbqazgrRlvzGwOz2S3JqhKMNZFiGOFv2o7w9HKpbc="}},"2":{"area":{"offset":"548864","size":"4096","type":"datashift","shift_size":"8388608"},"type":"reencrypt","key_size":1,"mode":"reencrypt","direction":"backward","priority":0}},"tokens":{},"segments":{"0":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096},"1":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,"flags":["backup-previous"]},"2":{"type":"crypt","offset":"25165824","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,"flags":["backup-final"]}},"digests":{"0":{"type":"pbkdf2","keyslots":["0"],"segments":["0","1"],"hash":"sha256","iterations":1000,"salt":"1+MfyZcWeXfeQI+sWOrn95TpkKunUp9tQfsUmysttgY=","digest":"4b++wAFWj4d+Cxw3wCpbf2ON3scofopCxwOcnCyqPic="},"1":{"type":"pbkdf2","keyslots":["1"],"segments":["2"],"hash":"sha256","iterations":1000,"salt":"oagR0DUU/e3Ygq/wA9X8Q0zPgcUBVJfCv1Bn9XwTfOk=","digest":"4Vj0FacHppixz9uV5yXzUbOv+OsY0pcJt4xW+MUqSFQ="},"2":{"type":"pbkdf2","keyslots":["2"],"segments":[],"hash":"sha256","iterations":1000,"salt":"5QcveJcNz7jsbgvXIuAUFmDOthYpjSr15e79GQ5Udk8=","digest":"LBFvBsBh+FTCGICI5DM2K5bfBAdKlbIPazia2G20fck="}},"config":{"json_size":"12288","keyslots_size":"16744448","requirements":{"mandatory":["online-reencrypt-v2"]}}}`

	// encrypt --reduce-device-size: datashift, backward, with a moved segment.
	encryptDatashiftMoved = `{"keyslots":{"0":{"type":"luks2","key_size":64,"af":{"type":"luks1","stripes":4000,"hash":"sha256"},"area":{"type":"raw","offset":"32768","size":"258048","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"rMafnXjV63ctzgNDoiUGHip7gFwrEXLVVUdCN+x6sDM="}},"1":{"area":{"offset":"290816","size":"4096","type":"datashift","shift_size":"16777216"},"type":"reencrypt","key_size":1,"mode":"encrypt","direction":"backward","priority":0}},"tokens":{},"segments":{"0":{"type":"linear","offset":"50331648","size":"16777216"},"1":{"type":"linear","offset":"16777216","size":"16777216"},"2":{"type":"linear","offset":"50331648","size":"16777216","flags":["backup-moved-segment"]},"3":{"type":"linear","offset":"0","size":"33554432","flags":["backup-previous"]},"4":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":512,"flags":["backup-final"]}},"digests":{"0":{"type":"pbkdf2","keyslots":["0"],"segments":["4"],"hash":"sha256","iterations":1000,"salt":"QIhrsMk6k9aV2gjWEIqqX7GCSet2mc3OImOuc0EfBtk=","digest":"8HUHcP/yFbRg2vCdqbq1tKh69JAoBIbXsW6dLF6yZdo="},"1":{"type":"pbkdf2","keyslots":["1"],"segments":[],"hash":"sha256","iterations":1000,"salt":"iSR++3Sdq2kWrAoth/YU+cSoWduPARwTHPzoJO70Vf0=","digest":"5aiI8TG5oMqvSul30OXOjm0bzMIXpfTK0JqDN8HHAvI="}},"config":{"json_size":"12288","keyslots_size":"16744448","requirements":{"mandatory":["online-reencrypt-v2"]}}}`

	// reencrypt, journal resilience, backward, crashed in its second hot
	// zone: the old part first, the hot zone, then the new part after it
	// (reencrypt_make_hot_segments_backward), the backups renumbered after
	// them and the hot zone named by both digests (reencrypt_assign_segments).
	reencryptJournalBackward = `{"keyslots":{"0":{"type":"luks2","key_size":64,"af":{"type":"luks1","stripes":4000,"hash":"sha256"},"area":{"type":"raw","offset":"32768","size":"258048","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"EwOl86GmKGij7ezCmSegqm7Iovs1IaPIDeUb1aW8Vis="}},"1":{"type":"luks2","key_size":64,"af":{"type":"luks1","stripes":4000,"hash":"sha256"},"area":{"type":"raw","offset":"290816","size":"258048","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"7M3gp1Grx7cyuM85ipNkhzh6OdNrlq5C649zv2aMlkI="}},"2":{"area":{"offset":"548864","size":"16228352","type":"journal"},"type":"reencrypt","key_size":1,"mode":"reencrypt","direction":"backward","priority":0}},"tokens":{},"segments":{"0":{"type":"crypt","offset":"16777216","size":"17874944","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096},"1":{"type":"crypt","offset":"34652160","size":"16228352","iv_tweak":"34912","encryption":"aes-xts-plain64","sector_size":4096,"flags":["in-reencryption"]},"2":{"type":"crypt","offset":"50880512","size":"dynamic","iv_tweak":"66608","encryption":"aes-xts-plain64","sector_size":4096},"3":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,"flags":["backup-previous"]},"4":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,"flags":["backup-final"]}},"digests":{"0":{"type":"pbkdf2","keyslots":["0"],"segments":["1","0","3"],"hash":"sha256","iterations":1000,"salt":"8KxSZeNK6WS46/jK0u2/jlQSVqc31WgVdskk/S7/+gY=","digest":"G/BRrLYPwIIcfqCHPkDVjEYJXY1GU1mA988a/0WlLg0="},"1":{"type":"pbkdf2","keyslots":["1"],"segments":["1","2","4"],"hash":"sha256","iterations":1000,"salt":"8fxNaKFC8e7Po3UJodoIq2LaW6qVhovloT5s8keRhkY=","digest":"Bo1c31mP/NpjzuHRwriVPsc0L4Q0+HtyUUkORhLgtbU="},"2":{"type":"pbkdf2","keyslots":["2"],"segments":[],"hash":"sha256","iterations":1000,"salt":"7KBwjQxJZBbgPSEugjRZ0UdxgzZC/BQFdAa7/A8B7Hg=","digest":"gXRyX82/WJO+EPgKunI9umzmN/dVtB/ZkyfcI+T/rrA="}},"config":{"json_size":"12288","keyslots_size":"16744448","requirements":{"mandatory":["online-reencrypt-v2"]}}}`

	// decrypt (detached header), none resilience, backward.
	decryptNoneBackward = `{"keyslots":{"0":{"type":"luks2","key_size":64,"af":{"type":"luks1","stripes":4000,"hash":"sha256"},"area":{"type":"raw","offset":"32768","size":"258048","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"7CgnZzPAadYr2l1dnftS2LdsxoVGalsThfWgRC4vWQM="}},"1":{"area":{"offset":"290816","size":"16486400","type":"none"},"type":"reencrypt","key_size":1,"mode":"decrypt","direction":"backward","priority":0}},"tokens":{},"segments":{"0":{"type":"crypt","offset":"0","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096},"1":{"type":"crypt","offset":"0","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,"flags":["backup-previous"]},"2":{"type":"linear","offset":"0","size":"dynamic","flags":["backup-final"]}},"digests":{"0":{"type":"pbkdf2","keyslots":["0"],"segments":["0","1"],"hash":"sha256","iterations":1000,"salt":"RdVSXwAhvofc86mTRAWlYk9254XA2FT8Tj/Ysf0Ibeo=","digest":"NGYY0jV4ILIjOYznNmVdu/KlJGrkkORQXKWzvP12xHk="},"1":{"type":"pbkdf2","keyslots":["1"],"segments":[],"hash":"sha256","iterations":25090,"salt":"30beFGbFnO1a/ElOsZF70XLlCgKEpimErNCtvS2FsF8=","digest":"hrtZgZnI5d65FP2YCSVtDqXkjvquO/YEd63MKAI46eM="}},"config":{"json_size":"12288","keyslots_size":"16744448","requirements":{"mandatory":["online-reencrypt-v2"]}}}`
)

// reencryptHeaderSize is the 16 KiB header area all the fixtures declare.
const reencryptHeaderSize = 16384

func parseReencryptFixture(t *testing.T, fixture string) *Metadata {
	t.Helper()
	m, err := ParseJSONMetadata([]byte(fixture), reencryptHeaderSize)
	if err != nil {
		t.Fatalf("ParseJSONMetadata: %v", err)
	}
	return m
}

func TestReencryptFixturesReadValidateAndRoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		want    ReencryptState
	}{
		{
			name:    "reencrypt checksum forward",
			fixture: reencryptChecksumForward,
			want: ReencryptState{
				Requirement: "online-reencrypt-v2", Version: 2, KeyslotID: "2",
				Keyslot:        ReencryptKeyslot{Mode: "reencrypt", Direction: "forward", Resilience: "checksum", Hash: "sha256", SectorSize: 4096},
				BackupPrevious: "1", BackupFinal: "2", OldDigest: "0", NewDigest: "1", VerificationDigest: "2",
			},
		},
		{
			name:    "reencrypt journal forward",
			fixture: reencryptJournalForward,
			want: ReencryptState{
				Requirement: "online-reencrypt-v2", Version: 2, KeyslotID: "2",
				Keyslot:        ReencryptKeyslot{Mode: "reencrypt", Direction: "forward", Resilience: "journal"},
				BackupPrevious: "1", BackupFinal: "2", OldDigest: "0", NewDigest: "1", VerificationDigest: "2",
			},
		},
		{
			name:    "reencrypt journal backward",
			fixture: reencryptJournalBackward,
			want: ReencryptState{
				Requirement: "online-reencrypt-v2", Version: 2, KeyslotID: "2",
				Keyslot:        ReencryptKeyslot{Mode: "reencrypt", Direction: "backward", Resilience: "journal"},
				BackupPrevious: "3", BackupFinal: "4", InReencryption: []string{"1"}, OldDigest: "0", NewDigest: "1", VerificationDigest: "2",
			},
		},
		{
			name:    "reencrypt datashift backward",
			fixture: reencryptDatashiftBackward,
			want: ReencryptState{
				Requirement: "online-reencrypt-v2", Version: 2, KeyslotID: "2",
				Keyslot:        ReencryptKeyslot{Mode: "reencrypt", Direction: "backward", Resilience: "datashift", ShiftSize: 8388608},
				BackupPrevious: "1", BackupFinal: "2", OldDigest: "0", NewDigest: "1", VerificationDigest: "2",
			},
		},
		{
			name:    "encrypt datashift with a moved segment",
			fixture: encryptDatashiftMoved,
			want: ReencryptState{
				Requirement: "online-reencrypt-v2", Version: 2, KeyslotID: "1",
				Keyslot:        ReencryptKeyslot{Mode: "encrypt", Direction: "backward", Resilience: "datashift", ShiftSize: 16777216},
				BackupPrevious: "3", BackupFinal: "4", BackupMoved: "2", OldDigest: "", NewDigest: "0", VerificationDigest: "1",
			},
		},
		{
			name:    "decrypt none backward",
			fixture: decryptNoneBackward,
			want: ReencryptState{
				Requirement: "online-reencrypt-v2", Version: 2, KeyslotID: "1",
				Keyslot:        ReencryptKeyslot{Mode: "decrypt", Direction: "backward", Resilience: "none"},
				BackupPrevious: "1", BackupFinal: "2", OldDigest: "0", NewDigest: "", VerificationDigest: "1",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := parseReencryptFixture(t, tt.fixture)
			if err := ValidateHeaderStructure(reencryptHeaderSize, m); err != nil {
				t.Fatalf("ValidateHeaderStructure: %v", err)
			}
			for _, id := range SortedIDs(m.Keyslots) {
				if err := ValidateKeyslot(id, m.Keyslots[id]); err != nil {
					t.Fatalf("ValidateKeyslot(%s): %v", id, err)
				}
			}

			state, ok, err := m.ReencryptState()
			if err != nil || !ok {
				t.Fatalf("ReencryptState = _, %v, %v; want a state", ok, err)
			}
			if !reflect.DeepEqual(*state, tt.want) {
				t.Errorf("ReencryptState =\n%+v\nwant\n%+v", *state, tt.want)
			}

			// Round trip: nothing invented, nothing dropped, and a second
			// encode is byte-identical to the first.
			hdr := &BinaryHeader{HeaderSize: reencryptHeaderSize}
			first, _, err := EncodeMetadataIgnoringRequirements(hdr, m)
			if err != nil {
				t.Fatalf("EncodeMetadataIgnoringRequirements: %v", err)
			}
			var original, encoded any
			if err := json.Unmarshal([]byte(tt.fixture), &original); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(first, &encoded); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(original, encoded) {
				t.Errorf("round trip changed the metadata:\n got %s\nwant %s", first, tt.fixture)
			}
			again, err := ParseJSONMetadata(first, reencryptHeaderSize)
			if err != nil {
				t.Fatalf("re-read: %v", err)
			}
			second, _, err := EncodeMetadataIgnoringRequirements(hdr, again)
			if err != nil {
				t.Fatalf("re-encode: %v", err)
			}
			if string(first) != string(second) {
				t.Errorf("re-encode is not byte-identical:\n%s\n%s", first, second)
			}

			// Every normal write is still refused.
			if _, _, err := EncodeMetadata(hdr, m); !errors.Is(err, ErrUnsupportedRequirement) {
				t.Errorf("EncodeMetadata error = %v, want ErrUnsupportedRequirement", err)
			}
			if err := CheckHeaderWritable(hdr, m); !errors.Is(err, ErrUnsupportedRequirement) {
				t.Errorf("CheckHeaderWritable error = %v, want ErrUnsupportedRequirement", err)
			}
		})
	}
}

// reencryptKeyslotOf decodes fixture without validation and returns its
// reencrypt keyslot.
func reencryptKeyslotOf(t *testing.T, fixture, id string) *Keyslot {
	t.Helper()
	var m Metadata
	if err := json.Unmarshal([]byte(fixture), &m); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return m.Keyslots[id]
}

func TestReencryptKeyslotRules(t *testing.T) {
	const checksumArea = `"type":"checksum","hash":"sha256","sector_size":4096`
	const datashiftArea = `"type":"datashift","shift_size":"16777216"`
	tests := []struct {
		name     string
		fixture  string
		id       string
		old, new string
		wantErr  bool
		want     ReencryptKeyslot
	}{
		{name: "invalid mode", fixture: reencryptChecksumForward, id: "2", old: `"mode":"reencrypt"`, new: `"mode":"rekey"`, wantErr: true},
		{name: "missing mode", fixture: reencryptChecksumForward, id: "2", old: `"mode":"reencrypt",`, new: ``, wantErr: true},
		{name: "mode not a string", fixture: reencryptChecksumForward, id: "2", old: `"mode":"reencrypt"`, new: `"mode":1`, wantErr: true},
		{name: "invalid direction", fixture: reencryptChecksumForward, id: "2", old: `"direction":"forward"`, new: `"direction":"sideways"`, wantErr: true},
		{name: "missing direction", fixture: reencryptChecksumForward, id: "2", old: `"direction":"forward",`, new: ``, wantErr: true},
		{name: "invalid area type", fixture: reencryptJournalForward, id: "2", old: `"type":"journal"`, new: `"type":"raw"`, wantErr: true},
		{name: "checksum without hash", fixture: reencryptChecksumForward, id: "2", old: `"hash":"sha256","sector_size"`, new: `"sector_size"`, wantErr: true},
		{name: "checksum without sector_size", fixture: reencryptChecksumForward, id: "2", old: `,"sector_size":4096}`, new: `}`, wantErr: true},
		{name: "checksum sector_size not a power of two", fixture: reencryptChecksumForward, id: "2", old: `"sector_size":4096}`, new: `"sector_size":3072}`, wantErr: true},
		{name: "checksum sector_size below 512", fixture: reencryptChecksumForward, id: "2", old: `"sector_size":4096}`, new: `"sector_size":256}`, wantErr: true},
		{name: "checksum sector_size as a string", fixture: reencryptChecksumForward, id: "2", old: `"sector_size":4096}`, new: `"sector_size":"4096"}`, wantErr: true},
		{name: "datashift unaligned shift_size", fixture: encryptDatashiftMoved, id: "1", old: `"shift_size":"16777216"`, new: `"shift_size":"16777000"`, wantErr: true},
		{name: "datashift zero shift_size", fixture: encryptDatashiftMoved, id: "1", old: `"shift_size":"16777216"`, new: `"shift_size":"0"`, wantErr: true},
		{name: "datashift shift_size as a number", fixture: encryptDatashiftMoved, id: "1", old: `"shift_size":"16777216"`, new: `"shift_size":16777216`, wantErr: true},
		{name: "datashift without shift_size", fixture: encryptDatashiftMoved, id: "1", old: `,"shift_size":"16777216"`, new: ``, wantErr: true},
		{name: "key_size 2", fixture: reencryptChecksumForward, id: "2", old: `"type":"reencrypt","key_size":1`, new: `"type":"reencrypt","key_size":2`, wantErr: true},
		{
			name: "datashift-checksum", fixture: encryptDatashiftMoved, id: "1", old: datashiftArea,
			new:  `"type":"datashift-checksum","hash":"sha256","sector_size":512,"shift_size":"16777216"`,
			want: ReencryptKeyslot{Mode: "encrypt", Direction: "backward", Resilience: "datashift-checksum", Hash: "sha256", SectorSize: 512, ShiftSize: 16777216},
		},
		{name: "datashift-checksum without hash", fixture: encryptDatashiftMoved, id: "1", old: datashiftArea, new: `"type":"datashift-checksum","sector_size":512,"shift_size":"16777216"`, wantErr: true},
		{
			name: "datashift-journal", fixture: encryptDatashiftMoved, id: "1", old: datashiftArea,
			new:  `"type":"datashift-journal","shift_size":"16777216"`,
			want: ReencryptKeyslot{Mode: "encrypt", Direction: "backward", Resilience: "datashift-journal", ShiftSize: 16777216},
		},
		{name: "unchanged checksum", fixture: reencryptChecksumForward, id: "2", old: checksumArea, new: checksumArea,
			want: ReencryptKeyslot{Mode: "reencrypt", Direction: "forward", Resilience: "checksum", Hash: "sha256", SectorSize: 4096}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(tt.fixture, tt.old) {
				t.Fatalf("fixture has no %s", tt.old)
			}
			k := reencryptKeyslotOf(t, strings.Replace(tt.fixture, tt.old, tt.new, 1), tt.id)
			view, err := k.Reencrypt()
			verr := ValidateKeyslot(tt.id, k)
			if tt.wantErr {
				if !errors.Is(err, errs.ErrInvalidKeyslot) || !errors.Is(verr, errs.ErrInvalidKeyslot) {
					t.Fatalf("Reencrypt error = %v, ValidateKeyslot error = %v; want ErrInvalidKeyslot", err, verr)
				}
				return
			}
			if err != nil || verr != nil {
				t.Fatalf("Reencrypt error = %v, ValidateKeyslot error = %v", err, verr)
			}
			if view != tt.want {
				t.Errorf("view = %+v, want %+v", view, tt.want)
			}
		})
	}
}

func TestReencryptKeyslotAreaBoundsStillApply(t *testing.T) {
	k := reencryptKeyslotOf(t, strings.Replace(reencryptChecksumForward, `"size":"16228352"`, `"size":"0"`, 1), "2")
	if err := ValidateKeyslot("2", k); !errors.Is(err, errs.ErrInvalidKeyslot) {
		t.Fatalf("ValidateKeyslot error = %v, want ErrInvalidKeyslot for an empty area", err)
	}
}

func TestLuks2KeyslotIsNotAReencryptKeyslot(t *testing.T) {
	m := parseReencryptFixture(t, reencryptChecksumForward)
	if err := ValidateKeyslot("0", m.Keyslots["0"]); err != nil {
		t.Fatalf("ValidateKeyslot on a luks2 keyslot: %v", err)
	}
	if _, err := m.Keyslots["0"].Reencrypt(); !errors.Is(err, errs.ErrInvalidKeyslot) {
		t.Fatalf("Reencrypt on a luks2 keyslot error = %v, want ErrInvalidKeyslot", err)
	}
	var nilKeyslot *Keyslot
	if _, err := nilKeyslot.Reencrypt(); !errors.Is(err, errs.ErrInvalidKeyslot) {
		t.Fatalf("Reencrypt on nil error = %v, want ErrInvalidKeyslot", err)
	}
	if err := validateReencryptKeyslot("", &Keyslot{Type: "reencrypt", KeySize: 1}); !errors.Is(err, errs.ErrInvalidKeyslot) {
		t.Fatalf("a reencrypt keyslot with no area: %v", err)
	}
}

func TestReencryptAmbiguousDigestsRefuseTheRead(t *testing.T) {
	tests := []struct {
		name     string
		old, new string
	}{
		{
			name: "backup-final named by two digests",
			old:  `"segments":["0","1"]`, new: `"segments":["0","1","2"]`,
		},
		{
			name: "one digest names both backups",
			old:  `"segments":["0","1"]`, new: `"segments":["0","1","2"]`,
		},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture := strings.Replace(reencryptChecksumForward, tt.old, tt.new, 1)
			if i == 1 {
				fixture = strings.Replace(fixture, `"keyslots":["1"],"segments":["2"]`, `"keyslots":["1"],"segments":[]`, 1)
			}
			_, err := ParseJSONMetadata([]byte(fixture), reencryptHeaderSize)
			if !errors.Is(err, errs.ErrInvalidHeader) {
				t.Fatalf("ParseJSONMetadata error = %v, want ErrInvalidHeader", err)
			}
			var m Metadata
			if err := json.Unmarshal([]byte(fixture), &m); err != nil {
				t.Fatal(err)
			}
			if _, ok, err := m.ReencryptState(); !ok || !errors.Is(err, errs.ErrInvalidHeader) {
				t.Fatalf("ReencryptState = _, %v, %v; want ErrInvalidHeader", ok, err)
			}
		})
	}
}

func TestReencryptStateErrors(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		edit    func(*Metadata)
		kind    error
	}{
		{
			name: "no reencrypt keyslot", fixture: reencryptChecksumForward,
			edit: func(m *Metadata) { delete(m.Keyslots, "2") }, kind: errs.ErrInvalidHeader,
		},
		{
			name: "two reencrypt keyslots", fixture: reencryptChecksumForward,
			edit: func(m *Metadata) { m.Keyslots["3"] = m.Keyslots["2"] }, kind: errs.ErrInvalidHeader,
		},
		{
			name: "invalid reencrypt keyslot", fixture: reencryptChecksumForward,
			edit: func(m *Metadata) { m.Keyslots["2"].KeySize = 64 }, kind: errs.ErrInvalidKeyslot,
		},
		{
			name: "no backup-final", fixture: reencryptChecksumForward,
			edit: func(m *Metadata) { delete(m.Segments, "2") }, kind: errs.ErrInvalidHeader,
		},
		{
			name: "encrypt with no new digest", fixture: encryptDatashiftMoved,
			edit: func(m *Metadata) { m.Digests["0"].Segments = []string{} }, kind: errs.ErrInvalidHeader,
		},
		{
			name: "decrypt with no old digest", fixture: decryptNoneBackward,
			edit: func(m *Metadata) { m.Digests["0"].Segments = []string{"0"} }, kind: errs.ErrInvalidHeader,
		},
		{
			name: "bad requirement version", fixture: reencryptChecksumForward,
			edit: func(m *Metadata) { m.Config.Requirements.Mandatory = []string{"online-reencrypt-v0"} }, kind: errs.ErrInvalidHeader,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m Metadata
			if err := json.Unmarshal([]byte(tt.fixture), &m); err != nil {
				t.Fatal(err)
			}
			tt.edit(&m)
			state, ok, err := m.ReencryptState()
			if !ok || state != nil || !errors.Is(err, tt.kind) {
				t.Fatalf("ReencryptState = %v, %v, %v; want an error of kind %v", state, ok, err, tt.kind)
			}
		})
	}
}

func TestReencryptStateVersionsAndAbsence(t *testing.T) {
	m := minimalValidMetadata()
	if state, ok, err := m.ReencryptState(); state != nil || ok || err != nil {
		t.Fatalf("ReencryptState on a plain header = %v, %v, %v; want nil, false, nil", state, ok, err)
	}
	if err := validateReencryptDigestsStructure(m); err != nil {
		t.Fatalf("digest check on a plain header: %v", err)
	}
	for flag, want := range map[string]int{"online-reencrypt": 1, "online-reencrypt-v2": 2, "online-reencrypt-v3": 3} {
		var md Metadata
		if err := json.Unmarshal([]byte(reencryptChecksumForward), &md); err != nil {
			t.Fatal(err)
		}
		md.Config.Requirements.Mandatory = []string{flag}
		state, ok, err := md.ReencryptState()
		if err != nil || !ok || state.Version != want || state.Requirement != flag {
			t.Errorf("%s: state = %+v, %v, %v; want version %d", flag, state, ok, err, want)
		}
	}
}

func TestReencryptInReencryptionSegments(t *testing.T) {
	var m Metadata
	if err := json.Unmarshal([]byte(reencryptChecksumForward), &m); err != nil {
		t.Fatal(err)
	}
	m.Segments["0"].unknown = unknownFields{"flags": json.RawMessage(`["in-reencryption"]`)}
	state, ok, err := m.ReencryptState()
	if err != nil || !ok {
		t.Fatalf("ReencryptState = _, %v, %v", ok, err)
	}
	if !reflect.DeepEqual(state.InReencryption, []string{"0"}) {
		t.Errorf("InReencryption = %v, want [0]", state.InReencryption)
	}
}

// reencryptMembers is the mode and direction a valid reencrypt keyslot
// carries as members this package does not model.
func reencryptMembers() unknownFields {
	return unknownFields{
		"mode":      json.RawMessage(`"reencrypt"`),
		"direction": json.RawMessage(`"forward"`),
	}
}

func TestSortedNumericIDs(t *testing.T) {
	got := sortedNumericIDs(map[string]int{"10": 0, "2": 0, "x": 0, "1": 0, "a": 0})
	want := []string{"1", "2", "10", "a", "x"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("sortedNumericIDs = %v, want %v", got, want)
	}
}

func TestReencryptVersionParse(t *testing.T) {
	for flag, want := range map[string]int{
		"online-reencrypt":    1,
		"online-reencrypt-v2": 2,
		"online-reencrypt-v3": 3,
	} {
		if got, err := reencryptVersion(flag); err != nil || got != want {
			t.Errorf("reencryptVersion(%q) = %d, %v; want %d", flag, got, err, want)
		}
	}
	for _, flag := range []string{
		"online-reencrypt-v+3",
		"online-reencrypt-v-3",
		"online-reencrypt-v0",
		"online-reencrypt-v",
		"online-reencrypt-v99999999999",
	} {
		if _, err := reencryptVersion(flag); err == nil {
			t.Errorf("reencryptVersion(%q) accepted a flag that names no version", flag)
		}
	}
}

// reencryptDataSize is the data the fixtures cover: a 64 MiB image whose
// data starts at 16 MiB.
const reencryptDataSize = 50331648

// segmentsJSON encodes a segment table as the header writes it.
func segmentsJSON(t *testing.T, segs map[string]*Segment) string {
	t.Helper()
	out, err := json.Marshal(segs)
	if err != nil {
		t.Fatalf("encode segments: %v", err)
	}
	return string(out)
}

// reencryptStateOf reads the fixture's reencryption state.
func reencryptStateOf(t *testing.T, m *Metadata) *ReencryptState {
	t.Helper()
	s, ok, err := m.ReencryptState()
	if err != nil || !ok {
		t.Fatalf("ReencryptState: ok=%v err=%v", ok, err)
	}
	return s
}

// checkpointOf is the checkpoint a Progress stands at.
func checkpointOf(p ReencryptProgress, direction string, dataSize uint64) (uint64, uint64) {
	if p.InHotzone {
		return p.Hotzone.Offset, p.Hotzone.Length
	}
	if direction == ReencryptDirectionForward {
		return p.Done.end(dataSize), 0
	}
	return p.Remaining.end(dataSize), 0
}

func TestReencryptProgressOfEachFixture(t *testing.T) {
	dynamic := ReencryptRange{Dynamic: true}
	tests := []struct {
		name     string
		fixture  string
		dataSize uint64
		want     ReencryptProgress
	}{
		{name: "reencrypt checksum forward", fixture: reencryptChecksumForward, dataSize: reencryptDataSize, want: ReencryptProgress{Remaining: dynamic}},
		{name: "reencrypt journal forward", fixture: reencryptJournalForward, dataSize: reencryptDataSize, want: ReencryptProgress{Remaining: dynamic}},
		{name: "reencrypt datashift backward", fixture: reencryptDatashiftBackward, dataSize: reencryptDataSize, want: ReencryptProgress{Remaining: dynamic}},
		{name: "encrypt datashift moved", fixture: encryptDatashiftMoved, dataSize: 33554432, want: ReencryptProgress{
			Remaining: ReencryptRange{Length: 33554432}, FixedLength: true,
		}},
		{name: "reencrypt journal backward", fixture: reencryptJournalBackward, dataSize: reencryptDataSize, want: ReencryptProgress{
			Done:      ReencryptRange{Offset: 34103296, Dynamic: true},
			Remaining: ReencryptRange{Length: 17874944},
			Hotzone:   ReencryptRange{Offset: 17874944, Length: 16228352},
			InHotzone: true,
		}},
		{name: "decrypt none backward", fixture: decryptNoneBackward, dataSize: reencryptDataSize, want: ReencryptProgress{Remaining: dynamic}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := parseReencryptFixture(t, tt.fixture)
			s := reencryptStateOf(t, m)
			p, err := s.Progress(m)
			if err != nil {
				t.Fatalf("Progress: %v", err)
			}
			if p != tt.want {
				t.Fatalf("Progress = %+v, want %+v", p, tt.want)
			}
			// Recomputing the table at the fixture's own checkpoint gives
			// the table cryptsetup wrote.
			offset, length := checkpointOf(p, s.Keyslot.Direction, tt.dataSize)
			got, err := ReencryptSegmentsAt(m, s, offset, length, tt.dataSize)
			if err != nil {
				t.Fatalf("ReencryptSegmentsAt(%d, %d): %v", offset, length, err)
			}
			if g, w := segmentsJSON(t, got), segmentsJSON(t, m.Segments); g != w {
				t.Fatalf("ReencryptSegmentsAt(%d, %d)\n got %s\nwant %s", offset, length, g, w)
			}
		})
	}
}

// linearize turns a segment into the linear one cryptsetup writes.
func linearize(seg *Segment) {
	seg.Type, seg.IVTweak, seg.Encryption, seg.SectorSize = "linear", "", "", 0
	seg.absent = segmentMemberIVTweak | segmentMemberEncryption | segmentMemberSectorSize
}

// reencryptScenario is a forward journal fixture recast to a mode and
// direction: encrypt starts from linear and decrypt ends in it.
func reencryptScenario(t *testing.T, mode, direction string, fixed bool) (*Metadata, *ReencryptState) {
	t.Helper()
	m := parseReencryptFixture(t, reencryptJournalForward)
	s := reencryptStateOf(t, m)
	s.Keyslot.Mode, s.Keyslot.Direction = mode, direction
	switch mode {
	case ReencryptModeEncrypt:
		linearize(m.Segments["0"])
		linearize(m.Segments[s.BackupPrevious])
	case ReencryptModeDecrypt:
		linearize(m.Segments[s.BackupFinal])
	}
	if fixed {
		m.Segments["0"].Size = strconv.FormatUint(reencryptDataSize, 10)
	}
	return m, s
}

// commitSegments makes a table the header's, as the run commits it, and
// moves a lone segment's digest to the new side once the run is done.
func commitSegments(m *Metadata, s *ReencryptState, segs map[string]*Segment, done bool) {
	m.Segments = segs
	s.BackupPrevious = segmentByFlag(m, SegmentFlagBackupPrevious)
	s.BackupFinal = segmentByFlag(m, SegmentFlagBackupFinal)
	s.BackupMoved = segmentByFlag(m, SegmentFlagBackupMoved)
	if done && s.Keyslot.Mode == ReencryptModeReencrypt {
		m.Digests[s.OldDigest].Segments = []string{s.BackupPrevious}
		m.Digests[s.NewDigest].Segments = []string{"0", s.BackupFinal}
	}
}

func TestReencryptSegmentsAtWalksAWholeRun(t *testing.T) {
	const zone = 16777216
	for _, mode := range []string{ReencryptModeReencrypt, ReencryptModeEncrypt, ReencryptModeDecrypt} {
		for _, direction := range []string{ReencryptDirectionForward, ReencryptDirectionBackward} {
			for _, fixed := range []bool{false, true} {
				t.Run(mode+" "+direction+" fixed="+strconv.FormatBool(fixed), func(t *testing.T) {
					m, s := reencryptScenario(t, mode, direction, fixed)
					forward := direction == ReencryptDirectionForward
					boundary := uint64(0)
					if !forward {
						boundary = reencryptDataSize
					}
					for step := 0; ; step++ {
						p, err := s.Progress(m)
						if err != nil {
							t.Fatalf("step %d: Progress: %v", step, err)
						}
						if p.Complete {
							if boundary != 0 && boundary != reencryptDataSize {
								t.Fatalf("step %d: complete at %d", step, boundary)
							}
							break
						}
						if step > 10 {
							t.Fatalf("the run does not end: %+v", p)
						}
						if got, _ := checkpointOf(p, direction, reencryptDataSize); got != boundary {
							t.Fatalf("step %d: checkpoint %d, want %d (%+v)", step, got, boundary, p)
						}
						offset, length := boundary, uint64(zone)
						if forward {
							length = min(length, reencryptDataSize-offset)
						} else {
							length = min(length, boundary)
							offset = boundary - length
						}
						hot, err := ReencryptSegmentsAt(m, s, offset, length, reencryptDataSize)
						if err != nil {
							t.Fatalf("step %d: hot table at %d+%d: %v", step, offset, length, err)
						}
						commitSegments(m, s, hot, false)
						if p, err = s.Progress(m); err != nil || !p.InHotzone || p.Hotzone != (ReencryptRange{Offset: offset, Length: length}) {
							t.Fatalf("step %d: hot Progress = %+v, %v", step, p, err)
						}
						// A resume rewrites the same hot table.
						again, err := ReencryptSegmentsAt(m, s, offset, length, reencryptDataSize)
						if err != nil || segmentsJSON(t, again) != segmentsJSON(t, hot) {
							t.Fatalf("step %d: resumed hot table differs: %v", step, err)
						}
						if forward {
							boundary = offset + length
						} else {
							boundary = offset
						}
						post, err := ReencryptSegmentsAt(m, s, boundary, 0, reencryptDataSize)
						if err != nil {
							t.Fatalf("step %d: post table at %d: %v", step, boundary, err)
						}
						commitSegments(m, s, post, (boundary == 0 && !forward) || (boundary == reencryptDataSize && forward))
					}
				})
			}
		}
	}
}

func TestReencryptSegmentsAtHotTables(t *testing.T) {
	m, s := reencryptScenario(t, ReencryptModeEncrypt, ReencryptDirectionForward, false)
	got, err := ReencryptSegmentsAt(m, s, 4096, 8192, reencryptDataSize)
	if err != nil {
		t.Fatalf("ReencryptSegmentsAt: %v", err)
	}
	want := `{"0":{"type":"crypt","offset":"16777216","size":"4096","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096},` +
		`"1":{"type":"crypt","offset":"16781312","size":"8192","iv_tweak":"8","encryption":"aes-xts-plain64","sector_size":4096,"flags":["in-reencryption"]},` +
		`"2":{"type":"linear","offset":"16789504","size":"dynamic"},` +
		`"3":{"type":"linear","offset":"16777216","size":"dynamic","flags":["backup-previous"]},` +
		`"4":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,"flags":["backup-final"]}}`
	if g := segmentsJSON(t, got); g != want {
		t.Fatalf("encrypt forward hot table\n got %s\nwant %s", g, want)
	}

	m, s = reencryptScenario(t, ReencryptModeDecrypt, ReencryptDirectionBackward, true)
	got, err = ReencryptSegmentsAt(m, s, reencryptDataSize-8192, 8192, reencryptDataSize)
	if err != nil {
		t.Fatalf("ReencryptSegmentsAt: %v", err)
	}
	want = `{"0":{"type":"crypt","offset":"16777216","size":"50323456","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096},` +
		`"1":{"type":"linear","offset":"67100672","size":"8192","flags":["in-reencryption"]},` +
		`"2":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":4096,"flags":["backup-previous"]},` +
		`"3":{"type":"linear","offset":"16777216","size":"dynamic","flags":["backup-final"]}}`
	if g := segmentsJSON(t, got); g != want {
		t.Fatalf("decrypt backward hot table\n got %s\nwant %s", g, want)
	}
}

func TestReencryptSegmentsAtMovedSegment(t *testing.T) {
	const dataSize, shift = 33554432, 16777216
	m := parseReencryptFixture(t, encryptDatashiftMoved)
	s := reencryptStateOf(t, m)
	for _, zone := range []uint64{shift, 0} {
		hot, err := ReencryptSegmentsAt(m, s, zone, shift, dataSize)
		if err != nil {
			t.Fatalf("hot table at %d: %v", zone, err)
		}
		commitSegments(m, s, hot, false)
		p, err := s.Progress(m)
		if err != nil || p.Hotzone != (ReencryptRange{Offset: zone, Length: shift}) {
			t.Fatalf("hot Progress at %d = %+v, %v", zone, p, err)
		}
		if again, err := ReencryptSegmentsAt(m, s, zone, shift, dataSize); err != nil || segmentsJSON(t, again) != segmentsJSON(t, hot) {
			t.Fatalf("resumed hot table at %d differs: %v", zone, err)
		}
		if _, err := ReencryptSegmentsAt(m, s, zone+4096, shift-4096, dataSize); !errors.Is(err, errs.ErrInvalidHeader) {
			t.Fatalf("another zone than the hot one: %v", err)
		}
		if _, err := ReencryptSegmentsAt(m, s, zone+4096, 0, dataSize); !errors.Is(err, errs.ErrInvalidHeader) {
			t.Fatalf("a boundary off the hot zone: %v", err)
		}
		post, err := ReencryptSegmentsAt(m, s, zone, 0, dataSize)
		if err != nil {
			t.Fatalf("post table at %d: %v", zone, err)
		}
		commitSegments(m, s, post, false)
		if p, err = s.Progress(m); err != nil || p.Done != (ReencryptRange{Offset: zone, Length: dataSize - zone, Dynamic: zone == 0}.normal()) {
			t.Fatalf("post Progress at %d = %+v, %v", zone, p, err)
		}
		if p.Complete != (zone == 0) {
			t.Fatalf("post Progress at %d: complete %v", zone, p.Complete)
		}
	}
	want := `{"0":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":512}`
	if g := segmentsJSON(t, m.Segments); !strings.HasPrefix(g, want) {
		t.Fatalf("final table %s", g)
	}
}

// normal drops the length of a range that runs to the end.
func (r ReencryptRange) normal() ReencryptRange {
	if r.Dynamic {
		r.Length = 0
	}
	return r
}

func TestReencryptSegmentsAtRefusesBadZones(t *testing.T) {
	backward := func() (*Metadata, *ReencryptState) {
		m := parseReencryptFixture(t, reencryptJournalBackward)
		return m, reencryptStateOf(t, m)
	}
	forwardMidRun := func() (*Metadata, *ReencryptState) {
		m, s := reencryptScenario(t, ReencryptModeReencrypt, ReencryptDirectionForward, false)
		post, err := ReencryptSegmentsAt(m, s, 16777216, 0, reencryptDataSize)
		if err != nil {
			t.Fatalf("post table: %v", err)
		}
		commitSegments(m, s, post, false)
		return m, s
	}
	moved := func() (*Metadata, *ReencryptState) {
		m := parseReencryptFixture(t, encryptDatashiftMoved)
		return m, reencryptStateOf(t, m)
	}
	tests := []struct {
		name     string
		state    func() (*Metadata, *ReencryptState)
		offset   uint64
		length   uint64
		dataSize uint64
		kind     error
	}{
		{name: "unaligned offset", state: backward, offset: 512, dataSize: reencryptDataSize},
		{name: "unaligned length", state: backward, offset: 4096, length: 4096 + 512, dataSize: reencryptDataSize},
		{name: "past the device end", state: backward, offset: reencryptDataSize, length: 4096, dataSize: reencryptDataSize},
		{name: "offset past the device end", state: backward, offset: reencryptDataSize + 4096, dataSize: reencryptDataSize},
		{name: "backward step over done data", state: backward, offset: 34103296, length: 4096, dataSize: reencryptDataSize},
		{name: "forward step over done data", state: forwardMidRun, offset: 0, length: 4096, dataSize: reencryptDataSize},
		{name: "zero data size", state: backward, dataSize: 0},
		{name: "data size off the sector grid", state: backward, dataSize: reencryptDataSize + 1},
		{name: "fixed length that is not the data size", state: moved, dataSize: reencryptDataSize},
		{name: "moved boundary that is not the run's", state: moved, offset: 4096, dataSize: 33554432},
		{name: "moved zone short of the linear end", state: moved, offset: 4096, length: 4096, dataSize: 33554432},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, s := tt.state()
			_, err := ReencryptSegmentsAt(m, s, tt.offset, tt.length, tt.dataSize)
			if !errors.Is(err, errs.ErrInvalidHeader) {
				t.Fatalf("ReencryptSegmentsAt(%d, %d, %d) = %v, want %v", tt.offset, tt.length, tt.dataSize, err, errs.ErrInvalidHeader)
			}
		})
	}

	m, s := moved()
	s.Keyslot.Mode, s.Keyslot.Direction = ReencryptModeDecrypt, ReencryptDirectionForward
	if _, err := ReencryptSegmentsAt(m, s, 0, 0, 33554432); !errors.Is(err, errs.ErrInvalidArgument) {
		t.Fatalf("decrypt forward with a moved segment: %v", err)
	}
}

func TestReencryptProgressRefusesWhatCryptsetupRefuses(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(m *Metadata)
	}{
		{name: "null segment", mutate: func(m *Metadata) { m.Segments["0"] = nil }},
		{name: "flags not strings", mutate: func(m *Metadata) { m.Segments["0"].unknown["flags"] = []byte(`[1]`) }},
		{name: "segment after a dynamic one", mutate: func(m *Metadata) { m.Segments["1"].Size = "dynamic" }},
		{name: "bad offset", mutate: func(m *Metadata) { m.Segments["0"].Offset = "x" }},
		{name: "bad size", mutate: func(m *Metadata) { m.Segments["0"].Size = "-1" }},
		{name: "two zones in reencryption", mutate: func(m *Metadata) {
			m.Segments["0"].unknown["flags"] = []byte(`["in-reencryption"]`)
		}},
		{name: "hot zone before the new data", mutate: func(m *Metadata) { m.Segments["1"].Offset = "4096" }},
		{name: "three segments with none hot", mutate: func(m *Metadata) { m.Segments["1"].unknown = nil }},
		{name: "no regular segment", mutate: func(m *Metadata) {
			for _, id := range []string{"0", "1", "2"} {
				delete(m.Segments, id)
			}
		}},
		{name: "backup-final missing", mutate: func(m *Metadata) { delete(m.Segments, "4") }},
		{name: "backup-final offset", mutate: func(m *Metadata) { m.Segments["4"].Offset = "" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := parseReencryptFixture(t, reencryptJournalBackward)
			s := reencryptStateOf(t, m)
			if m.Segments["0"].unknown == nil {
				m.Segments["0"].unknown = unknownFields{}
			}
			tt.mutate(m)
			if _, err := s.Progress(m); !errors.Is(err, errs.ErrInvalidHeader) {
				t.Fatalf("Progress = %v, want %v", err, errs.ErrInvalidHeader)
			}
		})
	}
}

func TestRemoveSegmentFlagKeepsTheOthers(t *testing.T) {
	seg := &Segment{unknown: unknownFields{"flags": []byte(`["in-reencryption","other"]`)}}
	removeSegmentFlag(seg, SegmentFlagInReencryption)
	if got := string(seg.unknown["flags"]); got != `["other"]` {
		t.Fatalf("flags = %s", got)
	}
	removeSegmentFlag(seg, "other")
	if _, ok := seg.unknown["flags"]; ok {
		t.Fatal("an emptied flags array is kept")
	}
	removeSegmentFlag(seg, "other")
	if cloneSegment(nil) != nil {
		t.Fatal("cloneSegment(nil) is not nil")
	}
}

// encodeReencryptFixture encodes m the way the fixtures were written.
func encodeReencryptFixture(t *testing.T, m *Metadata) []byte {
	t.Helper()
	hdr := &BinaryHeader{HeaderSize: reencryptHeaderSize}
	first, _, err := EncodeMetadataIgnoringRequirements(hdr, m)
	if err != nil {
		t.Fatalf("EncodeMetadataIgnoringRequirements: %v", err)
	}
	return first
}

func TestReencryptCheckpointReproducesEachFixture(t *testing.T) {
	tests := []struct {
		name     string
		fixture  string
		dataSize uint64
	}{
		{"reencrypt checksum forward", reencryptChecksumForward, reencryptDataSize},
		{"reencrypt journal forward", reencryptJournalForward, reencryptDataSize},
		{"reencrypt datashift backward", reencryptDatashiftBackward, reencryptDataSize},
		{"encrypt datashift moved", encryptDatashiftMoved, 33554432},
		{"reencrypt journal backward", reencryptJournalBackward, reencryptDataSize},
		{"decrypt none backward", decryptNoneBackward, reencryptDataSize},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := parseReencryptFixture(t, tt.fixture)
			s := reencryptStateOf(t, m)
			p, err := s.Progress(m)
			if err != nil {
				t.Fatalf("Progress: %v", err)
			}
			want := encodeReencryptFixture(t, m)
			offset, length := checkpointOf(p, s.Keyslot.Direction, tt.dataSize)
			got, err := ReencryptCheckpoint(m, s, offset, length, tt.dataSize)
			if err != nil {
				t.Fatalf("ReencryptCheckpoint(%d, %d): %v", offset, length, err)
			}
			if g := encodeReencryptFixture(t, got); !bytes.Equal(g, want) {
				t.Fatalf("ReencryptCheckpoint(%d, %d) does not encode as the fixture", offset, length)
			}
			if again := encodeReencryptFixture(t, m); !bytes.Equal(again, want) {
				t.Fatal("ReencryptCheckpoint changed its input")
			}
		})
	}
}

// TestReencryptWithResilienceMovesAChecksumRunToJournal: the reencrypt
// keyslot is rewritten with journal resilience over the same area, with
// no hash or block size, and m is left as it was.
func TestReencryptWithResilienceMovesAChecksumRunToJournal(t *testing.T) {
	m := parseReencryptFixture(t, reencryptChecksumForward)
	s := reencryptStateOf(t, m)
	before := encodeReencryptFixture(t, m)
	out, err := ReencryptWithResilience(m, s, ReencryptResilienceJournal)
	if err != nil {
		t.Fatalf("ReencryptWithResilience: %v", err)
	}
	if !bytes.Equal(encodeReencryptFixture(t, m), before) {
		t.Fatal("the resilience change modified its input")
	}
	got := reencryptStateOf(t, out)
	k := got.Keyslot
	if k.Resilience != ReencryptResilienceJournal || k.Hash != "" || k.SectorSize != 0 {
		t.Fatalf("keyslot = %+v, want journal with no hash or block", k)
	}
	if k.Mode != s.Keyslot.Mode || k.Direction != s.Keyslot.Direction || got.KeyslotID != s.KeyslotID {
		t.Fatalf("keyslot %s %+v lost the run's mode or direction", got.KeyslotID, k)
	}
	oa, na := m.Keyslots[s.KeyslotID].Area, out.Keyslots[s.KeyslotID].Area
	if oa.Offset != na.Offset || oa.Size != na.Size || !reflect.DeepEqual(m.Keyslots[s.KeyslotID].Priority, out.Keyslots[s.KeyslotID].Priority) {
		t.Fatal("the resilience change moved the area or changed the priority")
	}
}

// TestReencryptWithResilienceKeepsUnknownMembers: a member this package does
// not model survives the change on every object, the reencrypt keyslot and its
// area included, and only the old mode's own fields go.
func TestReencryptWithResilienceKeepsUnknownMembers(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(encodeReencryptFixture(t, parseReencryptFixture(t, reencryptChecksumForward)), &doc); err != nil {
		t.Fatal(err)
	}
	marked := 0
	mark := func(v any) {
		if o, ok := v.(map[string]any); ok {
			o["x_vendor"] = "keep"
			marked++
		}
	}
	mark(doc["config"])
	mark(doc["config"].(map[string]any)["requirements"])
	for _, table := range []string{"keyslots", "digests", "segments", "tokens"} {
		objects, _ := doc[table].(map[string]any)
		for _, o := range objects {
			mark(o)
			for _, member := range []string{"area", "kdf", "af"} {
				mark(o.(map[string]any)[member])
			}
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	m := &Metadata{}
	if err := json.Unmarshal(raw, m); err != nil {
		t.Fatal(err)
	}
	s := reencryptStateOf(t, m)
	for _, to := range []string{ReencryptResilienceJournal, ReencryptResilienceNone} {
		out, err := ReencryptWithResilience(m, s, to)
		if err != nil {
			t.Fatalf("%s: %v", to, err)
		}
		got := encodeReencryptFixture(t, out)
		if n := bytes.Count(got, []byte(`"x_vendor":"keep"`)); n != marked {
			t.Errorf("%s: %d of %d unknown members kept", to, n, marked)
		}
		var after map[string]any
		if err := json.Unmarshal(got, &after); err != nil {
			t.Fatal(err)
		}
		want := doc["keyslots"].(map[string]any)[s.KeyslotID].(map[string]any)["area"].(map[string]any)
		area := after["keyslots"].(map[string]any)[s.KeyslotID].(map[string]any)["area"].(map[string]any)
		for _, gone := range []string{"hash", "sector_size"} {
			if _, there := area[gone]; there {
				t.Errorf("%s: the area keeps the checksum field %s", to, gone)
			}
			delete(want, gone)
		}
		want["type"] = to
		if !reflect.DeepEqual(area, want) {
			t.Errorf("%s: area = %v, want %v", to, area, want)
		}
	}
}

// TestReencryptCopyKeepsUnknownMemberBytes: the copy a checkpoint is built
// from writes a carried member as it was read, <, > and & included, and
// shares no memory with its source.
func TestReencryptCopyKeepsUnknownMemberBytes(t *testing.T) {
	const member = `"x<y>":{"s":"a<b>c&d","e":"\u003c","n":1.50e0}`
	const doc = `{"keyslots":{},"tokens":{},"segments":{"0":{"type":"linear","offset":"0","size":"512",` + member + `}},` +
		`"digests":{"0":{"type":"pbkdf2","keyslots":[],"segments":[],"hash":"sha256","iterations":1000,"salt":"","digest":"",` + member + `}},` +
		`"config":{"json_size":"12288","keyslots_size":"0",` + member + `},` + member + `}`
	m := &Metadata{}
	if err := json.Unmarshal([]byte(doc), m); err != nil {
		t.Fatal(err)
	}
	m.DroppedNullEntries = []DroppedEntry{{Kind: "token", ID: "3"}}
	want := encodeReencryptFixture(t, m)
	if n := bytes.Count(want, []byte(member)); n != 4 {
		t.Fatalf("the source carries %d of 4 members\n%s", n, want)
	}

	out, err := cloneReencryptMetadata(m)
	if err != nil {
		t.Fatal(err)
	}
	if got := encodeReencryptFixture(t, out); !bytes.Equal(got, want) {
		t.Errorf("the copy encodes as\n%s\nwant\n%s", got, want)
	}
	digest, err := cloneDigest(m.Digests["0"])
	if err != nil {
		t.Fatal(err)
	}
	if got, err := MarshalCanonicalJSON(digest); err != nil || !bytes.Contains(got, []byte(member)) {
		t.Errorf("the digest copy encodes as %s, %v; want it to contain %s", got, err, member)
	}

	for _, unknown := range []unknownFields{
		out.unknown, out.Config.unknown, out.Segments["0"].unknown, out.Digests["0"].unknown, digest.unknown,
	} {
		for _, raw := range unknown {
			for i := range raw {
				raw[i] = 'X'
			}
		}
	}
	out.DroppedNullEntries[0].ID = "9"
	if got := encodeReencryptFixture(t, m); !bytes.Equal(got, want) {
		t.Errorf("writing to the copy changed the source\n%s", got)
	}
	if got := m.DroppedNullEntries[0].ID; got != "3" {
		t.Errorf("writing to the copy changed the source's dropped entry to %q", got)
	}
}

// TestSegmentFlagEditsKeepOtherFlagBytes: adding or removing a flag writes
// the other flags without escaping them.
func TestSegmentFlagEditsKeepOtherFlagBytes(t *testing.T) {
	seg := &Segment{unknown: unknownFields{"flags": json.RawMessage(`["a<b>c&d"]`)}}
	if err := addSegmentFlag(seg, "x"); err != nil {
		t.Fatal(err)
	}
	if got, want := string(seg.unknown["flags"]), `["a<b>c&d","x"]`; got != want {
		t.Errorf("after the add: flags = %s, want %s", got, want)
	}
	removeSegmentFlag(seg, "x")
	if got, want := string(seg.unknown["flags"]), `["a<b>c&d"]`; got != want {
		t.Errorf("after the removal: flags = %s, want %s", got, want)
	}
}

func TestReencryptWithResilienceRefusals(t *testing.T) {
	m := parseReencryptFixture(t, reencryptChecksumForward)
	s := reencryptStateOf(t, m)
	if _, err := ReencryptWithResilience(nil, s, ReencryptResilienceJournal); err == nil {
		t.Error("nil metadata accepted")
	}
	if _, err := ReencryptWithResilience(m, s, ReencryptResilienceChecksum); err == nil {
		t.Error("a move to checksum accepted")
	}
	shift := parseReencryptFixture(t, reencryptDatashiftBackward)
	if _, err := ReencryptWithResilience(shift, reencryptStateOf(t, shift), ReencryptResilienceJournal); err == nil {
		t.Error("a datashift run changed its resilience")
	}
	for name, mutate := range map[string]func(*Keyslot){
		"no area":    func(k *Keyslot) { k.Area = nil },
		"bad offset": func(k *Keyslot) { k.Area.Offset = "x" },
		"bad size":   func(k *Keyslot) { k.Area.Size = "-1" },
	} {
		c := parseReencryptFixture(t, reencryptChecksumForward)
		cs := reencryptStateOf(t, c)
		mutate(c.Keyslots[cs.KeyslotID])
		if _, err := ReencryptWithResilience(c, cs, ReencryptResilienceNone); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReencryptCheckpointRefusesMissingDigests(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		drop    func(s *ReencryptState) string
	}{
		{"reencrypt old", reencryptChecksumForward, func(s *ReencryptState) string { return s.OldDigest }},
		{"reencrypt new", reencryptChecksumForward, func(s *ReencryptState) string { return s.NewDigest }},
		{"encrypt new", encryptDatashiftMoved, func(s *ReencryptState) string { return s.NewDigest }},
		{"decrypt old", decryptNoneBackward, func(s *ReencryptState) string { return s.OldDigest }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := parseReencryptFixture(t, tt.fixture)
			s := reencryptStateOf(t, m)
			delete(m.Digests, tt.drop(s))
			_, err := ReencryptCheckpoint(m, s, 0, 0, reencryptDataSize)
			if !errors.Is(err, errs.ErrInvalidHeader) {
				t.Fatalf("ReencryptCheckpoint error = %v, want ErrInvalidHeader", err)
			}
		})
	}
	if _, err := ReencryptCheckpoint(nil, nil, 0, 0, 0); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("nil input error = %v, want ErrInvalidHeader", err)
	}
}

// stripReencryptInit undoes what reencrypt_init added to a fixture and
// returns the stripped header with the parameters read from the fixture.
func stripReencryptInit(t *testing.T, m *Metadata, s *ReencryptState) (*Metadata, ReencryptInitParams) {
	t.Helper()
	p := ReencryptInitParams{
		Keyslot:          s.Keyslot,
		MoveFirstSegment: s.BackupMoved != "",
		Version:          s.Version,
	}
	if final := m.Segments[s.BackupFinal]; final.Type == "crypt" {
		p.Encryption, p.SectorSize = final.Encryption, final.SectorSize
	}
	if s.Keyslot.Mode != ReencryptModeDecrypt {
		p.NewDigestID, p.NewDigest = s.NewDigest, m.Digests[s.NewDigest]
		delete(m.Digests, s.NewDigest)
	}
	if s.VerificationDigest != "" {
		p.VerificationDigestID, p.VerificationDigest = s.VerificationDigest, m.Digests[s.VerificationDigest]
		delete(m.Digests, s.VerificationDigest)
	}
	delete(m.Keyslots, s.KeyslotID)
	backups := []string{s.BackupPrevious, s.BackupFinal, s.BackupMoved}
	for _, id := range backups {
		delete(m.Segments, id)
	}
	for _, d := range m.Digests {
		d.Segments = slices.DeleteFunc(d.Segments, func(id string) bool { return slices.Contains(backups, id) })
	}
	r := m.Config.Requirements
	r.Mandatory = slices.DeleteFunc(r.Mandatory, func(f string) bool { return f == s.Requirement })
	if len(r.Mandatory) == 0 {
		m.Config.Requirements = nil
	}
	if _, in, err := m.ReencryptState(); in || err != nil {
		t.Fatalf("stripped header still in reencryption (err %v)", err)
	}
	return m, p
}

func TestReencryptInitReproducesEachInitOnlyFixture(t *testing.T) {
	for _, tt := range []struct{ name, fixture string }{
		{"reencrypt checksum forward", reencryptChecksumForward},
		{"reencrypt journal forward", reencryptJournalForward},
		{"reencrypt datashift backward", reencryptDatashiftBackward},
		{"encrypt datashift moved", encryptDatashiftMoved},
		{"decrypt none backward", decryptNoneBackward},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture := parseReencryptFixture(t, tt.fixture)
			want := encodeReencryptFixture(t, fixture)
			s := reencryptStateOf(t, fixture)
			stripped, p := stripReencryptInit(t, parseReencryptFixture(t, tt.fixture), s)
			before := encodeReencryptFixture(t, stripped)
			got, err := ReencryptInit(stripped, p)
			if err != nil {
				t.Fatalf("ReencryptInit: %v", err)
			}
			if g := encodeReencryptFixture(t, got); !bytes.Equal(g, want) {
				t.Fatalf("ReencryptInit does not encode as the fixture\n got %s\nwant %s", g, want)
			}
			if again := encodeReencryptFixture(t, stripped); !bytes.Equal(again, before) {
				t.Fatal("ReencryptInit changed its input")
			}
			back, in, err := got.ReencryptState()
			if err != nil || !in {
				t.Fatalf("ReencryptState of the init header: in %v, err %v", in, err)
			}
			if back.KeyslotID != s.KeyslotID || back.Keyslot != s.Keyslot {
				t.Fatalf("ReencryptState = %+v, want %+v", back, s)
			}
		})
	}
}

func TestReencryptInitRefusals(t *testing.T) {
	base := func(t *testing.T) (*Metadata, ReencryptInitParams) {
		m := parseReencryptFixture(t, reencryptChecksumForward)
		return stripReencryptInit(t, m, reencryptStateOf(t, m))
	}
	tests := []struct {
		name   string
		change func(m *Metadata, p *ReencryptInitParams)
		want   error
	}{
		{"already in reencryption", func(m *Metadata, _ *ReencryptInitParams) {
			m.Config.Requirements = &Requirements{Mandatory: []string{"online-reencrypt-v2"}}
		}, errs.ErrInvalidHeader},
		{"reencrypt keyslot present", func(m *Metadata, _ *ReencryptInitParams) {
			m.Keyslots["5"] = reencryptKeyslotJSON(ReencryptKeyslot{Mode: "reencrypt", Direction: "forward", Resilience: "none"}, 0, 0)
		}, errs.ErrInvalidHeader},
		{"backup segment present", func(m *Metadata, _ *ReencryptInitParams) {
			seg := cloneSegment(m.Segments["0"])
			if err := addSegmentFlag(seg, SegmentFlagBackupFinal); err != nil {
				panic(err)
			}
			m.Segments["1"] = seg
		}, errs.ErrInvalidHeader},
		{"no old digest for reencrypt", func(m *Metadata, _ *ReencryptInitParams) {
			for _, d := range m.Digests {
				d.Segments = []string{}
			}
		}, errs.ErrInvalidHeader},
		{"no free keyslot area", func(m *Metadata, _ *ReencryptInitParams) {
			m.Keyslots["1"].Area.Size = "16486400"
		}, errs.ErrInvalidHeader},
		{"no free keyslot id", func(m *Metadata, _ *ReencryptInitParams) {
			for i := 0; i < MaxKeyslots; i++ {
				if id := strconv.Itoa(i); m.Keyslots[id] == nil {
					m.Keyslots[id] = m.Keyslots["0"]
				}
			}
		}, errs.ErrInvalidHeader},
		{"forward shift past data offset", func(_ *Metadata, p *ReencryptInitParams) {
			p.Keyslot = ReencryptKeyslot{Mode: "reencrypt", Direction: "forward", Resilience: "datashift", ShiftSize: 1 << 30}
		}, errs.ErrInvalidHeader},
		{"no segment", func(m *Metadata, _ *ReencryptInitParams) {
			m.Segments = map[string]*Segment{}
		}, errs.ErrInvalidHeader},
		{"version 0", func(_ *Metadata, p *ReencryptInitParams) { p.Version = 0 }, errs.ErrInvalidArgument},
		{"bad mode", func(_ *Metadata, p *ReencryptInitParams) { p.Keyslot.Mode = "rotate" }, errs.ErrInvalidArgument},
		{"shift without datashift", func(_ *Metadata, p *ReencryptInitParams) { p.Keyslot.ShiftSize = 512 }, errs.ErrInvalidArgument},
		{"move outside encrypt", func(_ *Metadata, p *ReencryptInitParams) { p.MoveFirstSegment = true }, errs.ErrInvalidArgument},
		{"missing new digest", func(_ *Metadata, p *ReencryptInitParams) { p.NewDigest = nil }, errs.ErrInvalidArgument},
		{"new digest is old", func(_ *Metadata, p *ReencryptInitParams) { p.NewDigestID = "0" }, errs.ErrInvalidArgument},
		{"new digest id taken", func(m *Metadata, p *ReencryptInitParams) { m.Digests[p.NewDigestID] = m.Digests["0"] }, errs.ErrInvalidArgument},
		{"decrypt with new digest", func(_ *Metadata, p *ReencryptInitParams) { p.Keyslot.Mode = "decrypt" }, errs.ErrInvalidArgument},
		{"no encryption", func(_ *Metadata, p *ReencryptInitParams) { p.Encryption = "" }, errs.ErrInvalidArgument},
		{"bad sector size", func(_ *Metadata, p *ReencryptInitParams) { p.SectorSize = 1000 }, errs.ErrInvalidArgument},
		{"v2 without verification digest", func(_ *Metadata, p *ReencryptInitParams) { p.VerificationDigest = nil }, errs.ErrInvalidArgument},
		{"v1 with verification digest", func(_ *Metadata, p *ReencryptInitParams) { p.Version = 1 }, errs.ErrInvalidArgument},
		{"shared digest ids", func(_ *Metadata, p *ReencryptInitParams) { p.VerificationDigestID = p.NewDigestID }, errs.ErrInvalidArgument},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, p := base(t)
			tt.change(m, &p)
			if _, err := ReencryptInit(m, p); !errors.Is(err, tt.want) {
				t.Fatalf("ReencryptInit error = %v, want %v", err, tt.want)
			}
		})
	}
	if _, err := ReencryptInit(nil, ReencryptInitParams{}); !errors.Is(err, errs.ErrInvalidHeader) {
		t.Fatalf("nil metadata error = %v, want ErrInvalidHeader", err)
	}
}

func TestReencryptInitVersionOneAndForwardDatashift(t *testing.T) {
	m := parseReencryptFixture(t, reencryptChecksumForward)
	stripped, p := stripReencryptInit(t, m, reencryptStateOf(t, m))
	p.Version, p.VerificationDigestID, p.VerificationDigest = 1, "", nil
	p.Keyslot = ReencryptKeyslot{Mode: "reencrypt", Direction: "forward", Resilience: "datashift", ShiftSize: 8388608}
	got, err := ReencryptInit(stripped, p)
	if err != nil {
		t.Fatalf("ReencryptInit: %v", err)
	}
	s, in, err := got.ReencryptState()
	if err != nil || !in {
		t.Fatalf("ReencryptState: in %v, err %v", in, err)
	}
	if s.Requirement != "online-reencrypt" || s.Version != 1 {
		t.Fatalf("requirement %q version %d", s.Requirement, s.Version)
	}
	// LUKS2_set_keyslots_size: keyslots end at the new data offset.
	if got.Config.KeyslotsSize != "8355840" {
		t.Fatalf("keyslots_size = %s, want 8355840", got.Config.KeyslotsSize)
	}
	if final := got.Segments[s.BackupFinal]; final.Offset != "8388608" {
		t.Fatalf("final offset = %s, want 8388608", final.Offset)
	}
	if area := got.Keyslots[s.KeyslotID].Area; area.Offset != "548864" || area.Size != "4096" {
		t.Fatalf("area = %s+%s, want 548864+4096", area.Offset, area.Size)
	}
}
