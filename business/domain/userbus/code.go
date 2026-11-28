package userbus

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
	"uuid"
)

// A sign-in code is six digits sent by email and typed on the page that said
// to check for it. Copied from drop-in forms, whose code.go explains at
// length why a code rather than a link (it carries across devices, mail
// clients offer to copy it, and no scanner fetches it), and why six digits
// are enough given what surrounds them:
//
//   - only the newest code for a person works;
//   - each code allows codeTries attempts, reserved before the comparison
//     in one statement, so concurrent guesses can't overshoot;
//   - a person allows codeBudget wrong codes in CodeBudgetWindow across all
//     their codes, so asking for fresh codes doesn't buy fresh guesses.
//
// The code is stored as a SHA-256 of itself and its row's id. A database
// reader could reverse it in under a second while it lives (ten minutes);
// that reader already holds everything a session would show them.

// codeDigits is how long a code is: six, because it is what a person expects
// and what a mail client recognises.
const codeDigits = 6

// mintCode is a fresh code, every value equally likely. rand.Int rather than
// random bytes modulo a million, which would favour the low codes.
func mintCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic("crypto/rand failed: " + err.Error())
	}

	return fmt.Sprintf("%0*d", codeDigits, n.Int64())
}

// codeSecret is what is hashed for a code: the code with its row's id, so two
// people given the same six digits don't store the same hash.
func codeSecret(id uuid.UUID, code string) string {
	return id.String() + ":" + code
}

// normaliseCode accepts a code as someone might type or paste it, with
// spaces or a dash, and returns its digits, or empty when it isn't one.
func normaliseCode(typed string) string {
	var b strings.Builder

	for _, r := range typed {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '\t':
		default:
			return ""
		}
	}

	if b.Len() != codeDigits {
		return ""
	}

	return b.String()
}
