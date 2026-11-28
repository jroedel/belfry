package sentinelbus

import (
	"crypto/rand"
	"strings"

	"github.com/jroedel/belfry/foundation/credential"
)

// An enrolment code is eight characters, shown XXXX-XXXX (docs/05). The
// alphabet is 32 characters, so each is exactly five random bits, and it
// leaves out 0, O, 1 and I, which read alike on a label or over the phone.
// Forty bits, alive for 30 minutes, behind a per-source throttle: nobody
// guesses one.
const codeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// mintCode is a new code, as shown.
func mintCode() string {
	b := make([]byte, 8)
	rand.Read(b)

	var sb strings.Builder
	for i, c := range b {
		if i == 4 {
			sb.WriteByte('-')
		}
		sb.WriteByte(codeAlphabet[c&31])
	}
	return sb.String()
}

// normaliseCode is a code as it is hashed: upper case, with the hyphen and
// any spaces gone, so "abcd efgh" and "ABCD-EFGH" are one code.
func normaliseCode(typed string) string {
	var sb strings.Builder
	for _, r := range strings.ToUpper(typed) {
		if r != '-' && r != ' ' {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// codeHash is what is stored and looked up. The code is the whole secret,
// so the hash is the key: there is no identifier half to look up first.
func codeHash(typed string) []byte {
	return credential.Hash("belfry-enrolment-code:" + normaliseCode(typed))
}
