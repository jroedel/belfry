package netprobe_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/jroedel/belfry/foundation/netprobe"
)

// answer makes the reply to query: an A record, or rcode when it isn't
// success.
func answer(t *testing.T, query []byte, rcode dnsmessage.RCode, id uint16) []byte {
	t.Helper()

	var q dnsmessage.Message
	if err := q.Unpack(query); err != nil {
		t.Errorf("the probe sent something that isn't DNS: %v", err)
		return nil
	}
	if id == 0 {
		id = q.ID
	}

	m := dnsmessage.Message{
		ID: id, Response: true, RCode: rcode,
		Questions: q.Questions,
	}
	if rcode == dnsmessage.RCodeSuccess {
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
		}}
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// udpServer answers each datagram with reply's result, on loopback.
func udpServer(t *testing.T, reply func(req []byte) [][]byte) string {
	t.Helper()

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			for _, out := range reply(append([]byte(nil), buf[:n]...)) {
				conn.WriteTo(out, from)
			}
		}
	}()
	return conn.LocalAddr().String()
}

func TestDNS(t *testing.T) {
	ok := udpServer(t, func(req []byte) [][]byte {
		// A stray reply to another query comes first, and is passed over.
		return [][]byte{answer(t, req, dnsmessage.RCodeSuccess, 1), answer(t, req, dnsmessage.RCodeSuccess, 0)}
	})
	if took, err := netprobe.DNS(t.Context(), ok, "example.org"); err != nil || took < 0 {
		t.Errorf("DNS against a good server = %v, %v", took, err)
	}

	failing := udpServer(t, func(req []byte) [][]byte {
		return [][]byte{answer(t, req, dnsmessage.RCodeServerFailure, 0)}
	})
	if _, err := netprobe.DNS(t.Context(), failing, "example.org"); !errors.Is(err, netprobe.ErrAnswer) {
		t.Errorf("DNS against a failing server = %v, want ErrAnswer", err)
	}

	silent := udpServer(t, func([]byte) [][]byte { return nil })
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err := netprobe.DNS(ctx, silent, "example.org"); err == nil {
		t.Error("DNS against a silent server succeeded")
	}
}

func TestDoT(t *testing.T) {
	cert, pool := selfSigned(t, "dot.example.org")

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var size [2]byte
				if _, err := io.ReadFull(conn, size[:]); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(conn, query); err != nil {
					return
				}
				reply := answer(t, query, dnsmessage.RCodeSuccess, 0)
				conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
			}()
		}
	}()

	cfg := &tls.Config{RootCAs: pool}
	if took, err := netprobe.DoT(t.Context(), ln.Addr().String(), "dot.example.org", "example.org", cfg); err != nil || took < 0 {
		t.Errorf("DoT against a good server = %v, %v", took, err)
	}

	// The certificate is checked against the name the site configured.
	if _, err := netprobe.DoT(t.Context(), ln.Addr().String(), "other.example.org", "example.org", cfg); err == nil {
		t.Error("DoT accepted a certificate for another name")
	}
}

func selfSigned(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},

		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := x509.ParseCertificate(der)

	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

func TestHTTP(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/204", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/portal", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://portal.example.org/signin", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	res, err := netprobe.HTTP(t.Context(), nil, srv.URL+"/204")
	if err != nil || res.Status != http.StatusNoContent || res.Took < 0 {
		t.Errorf("HTTP against a 204 = %+v, %v", res, err)
	}

	res, err = netprobe.HTTP(t.Context(), nil, srv.URL+"/portal")
	if err != nil || res.Status != http.StatusFound || res.Location != "http://portal.example.org/signin" {
		t.Errorf("HTTP against a portal = %+v, %v; want the redirect, not followed", res, err)
	}
}

// ntpServer answers like a server whose clock is ahead of this one's by
// ahead, at stratum.
func ntpServer(t *testing.T, ahead time.Duration, stratum byte) string {
	return udpServer(t, func(req []byte) [][]byte {
		if len(req) < 48 {
			return nil
		}
		now := toNTP(time.Now().Add(ahead))
		resp := make([]byte, 48)
		resp[0] = 4<<3 | 4
		resp[1] = stratum
		copy(resp[24:32], req[40:48])
		binary.BigEndian.PutUint64(resp[32:], now)
		binary.BigEndian.PutUint64(resp[40:], now)
		return [][]byte{resp}
	})
}

func toNTP(t time.Time) uint64 {
	d := t.Sub(time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC))
	return uint64(d/time.Second)<<32 | uint64(d%time.Second)<<32/uint64(time.Second)
}

func TestNTP(t *testing.T) {
	res, err := netprobe.NTP(t.Context(), ntpServer(t, 3*time.Second, 2))
	if err != nil {
		t.Fatal(err)
	}
	if off := res.Offset - 3*time.Second; off < -200*time.Millisecond || off > 200*time.Millisecond || res.Stratum != 2 {
		t.Errorf("NTP against a server 3 s ahead = %+v", res)
	}

	if _, err := netprobe.NTP(t.Context(), ntpServer(t, 0, 0)); !errors.Is(err, netprobe.ErrAnswer) {
		t.Errorf("NTP against an unsynchronised server = %v, want ErrAnswer", err)
	}
}

// A loopback answer can come back within the clock's resolution, which on
// Windows reads as no time at all; so a time is checked for being an
// answer, not for being more than zero.
func TestPingLoopback(t *testing.T) {
	took, err := netprobe.Ping(t.Context(), netip.MustParseAddr("127.0.0.1"))
	if errors.Is(err, netprobe.ErrNoICMP) {
		t.Skip("this machine lets the test send no ICMP echo")
	}
	if err != nil || took < 0 {
		t.Errorf("Ping 127.0.0.1 = %v, %v", took, err)
	}
}
