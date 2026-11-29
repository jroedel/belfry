//go:build linux

package netprobe_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jroedel/belfry/foundation/netprobe"
	"golang.org/x/net/dns/dnsmessage"
)

// A probe bound to the loopback reaches a server on it; one bound to an
// interface that isn't there doesn't go anywhere else instead.
func TestAProbeBoundToAnInterfaceUsesOnlyIt(t *testing.T) {
	server := udpServer(t, func(req []byte) [][]byte { return [][]byte{answer(t, req, dnsmessage.RCodeSuccess, 0)} })

	if _, err := netprobe.DNS(netprobe.OnInterface(t.Context(), "lo"), server, "example.org"); err != nil {
		t.Skipf("binding to lo isn't allowed here (it needs CAP_NET_RAW before Linux 5.7): %v", err)
	}
	if _, err := netprobe.DNS(netprobe.OnInterface(t.Context(), "belfry-none0"), server, "example.org"); err == nil {
		t.Error("a DNS probe bound to a missing interface was answered")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(srv.Close)
	if res, err := netprobe.HTTP(t.Context(), netprobe.BoundClient("lo"), srv.URL); err != nil || res.Status != http.StatusNoContent {
		t.Errorf("an HTTP probe bound to lo = %+v, %v", res, err)
	}
	if _, err := netprobe.HTTP(t.Context(), netprobe.BoundClient("belfry-none0"), srv.URL); err == nil {
		t.Error("an HTTP probe bound to a missing interface was answered")
	}
}
