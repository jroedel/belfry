package sentinel

import (
	"context"
	"crypto/ed25519"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"os"
	"runtime"

	"github.com/jroedel/belfry/app/sentinel/hub"
	"github.com/jroedel/belfry/business/wire"
)

// Enrol presents code to the belfry at hubAddr with two new key pairs, and
// keeps the identity belfry gives back in dir (docs/05, "Enrolment").
//
// An identity already in dir is replaced only once belfry has accepted the
// new one, so a mistyped code leaves an enrolled sentinel as it was.
func Enrol(ctx context.Context, dir, hubAddr, code, version string) (Identity, error) {
	base, err := hub.Parse(hubAddr)
	if err != nil {
		return Identity{}, err
	}

	sign, seal, err := newKeys()
	if err != nil {
		return Identity{}, fmt.Errorf("making keys: %w", err)
	}

	host, _ := os.Hostname()
	body, err := json.Marshal(wire.EnrolRequest{
		Code:     code,
		SignKey:  sign.Public().(ed25519.PublicKey),
		SealKey:  seal.PublicKey().Bytes(),
		Version:  version,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		Hostname: host,
	})
	if err != nil {
		return Identity{}, err
	}

	c := NewClient(base, Identity{})

	var ans wire.EnrolAnswer
	if err := c.do(ctx, http.MethodPost, wire.PathEnrol, body, false, false, &ans); err != nil {
		return Identity{}, err
	}

	id := Identity{
		Sentinel: ans.Sentinel,
		Site:     ans.Site,
		Name:     ans.Name,
		Hub:      base.String(),
		SignKey:  sign,
		SealKey:  seal.Bytes(),
		Settings: ans.Settings,
	}
	if err := id.save(dir); err != nil {
		return Identity{}, fmt.Errorf("belfry enrolled this sentinel, but its identity could not be saved in %s: %w", dir, err)
	}

	return id, nil
}
