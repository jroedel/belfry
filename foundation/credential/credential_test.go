package credential_test

import (
	"errors"
	"testing"

	"github.com/jroedel/belfry/foundation/credential"
)

func TestRoundTrip(t *testing.T) {
	c := credential.Mint()

	id, secret, err := credential.Split(c.String())
	if err != nil || id != c.ID || secret != c.Secret {
		t.Fatalf("Split(%q) = %v, %q, %v", c.String(), id, secret, err)
	}
	if !credential.Verify(c.Hash, secret) {
		t.Error("the minted secret does not verify")
	}
	if credential.Verify(c.Hash, secret+"x") {
		t.Error("a changed secret verifies")
	}
}

func TestSplitRefusesMalformed(t *testing.T) {
	for _, in := range []string{"", "nodot", "not-a-uuid.ABCDEFGHIJKLMNOPQRSTUVWX", credential.Mint().ID.String() + ".short"} {
		if _, _, err := credential.Split(in); !errors.Is(err, credential.ErrMalformed) {
			t.Errorf("Split(%q) = %v; want ErrMalformed", in, err)
		}
	}
}
