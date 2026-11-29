package netprobe

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DNS asks server (host:port, port 53 usually) for name's A records over
// UDP and returns how long the answer took. An answer with an error code,
// or with no address, is ErrAnswer: a resolver that can't resolve a name
// that exists is what the probe is there to catch.
func DNS(ctx context.Context, server, name string) (time.Duration, error) {
	ctx, cancel := withTimeout(ctx)
	defer cancel()

	query, id, err := buildQuery(name)
	if err != nil {
		return 0, err
	}

	conn, err := dialer(ctx).DialContext(ctx, "udp", server)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}

	start := time.Now()
	if _, err := conn.Write(query); err != nil {
		return 0, err
	}

	// A stray datagram, such as a late answer to an earlier query, is read
	// past rather than taken for this one's.
	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return 0, err
		}
		if err := checkAnswer(buf[:n], id); err == errOtherQuery {
			continue
		} else if err != nil {
			return 0, err
		}
		return time.Since(start), nil
	}
}

// DoT asks server (host:port, port 853 usually) for name's A records over
// TLS (RFC 7858) and returns how long it took, the TLS handshake included,
// since that is part of what a client of the server waits for. The
// server's certificate must be valid for serverName. config, when not nil,
// is the base TLS configuration; tests use it to trust their own server.
func DoT(ctx context.Context, server, serverName, name string, config *tls.Config) (time.Duration, error) {
	ctx, cancel := withTimeout(ctx)
	defer cancel()

	query, id, err := buildQuery(name)
	if err != nil {
		return 0, err
	}

	cfg := &tls.Config{}
	if config != nil {
		cfg = config.Clone()
	}
	cfg.ServerName = serverName
	cfg.MinVersion = tls.VersionTLS12

	start := time.Now()

	d := tls.Dialer{NetDialer: dialer(ctx), Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}

	// Over a stream, each message is preceded by its length.
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	if _, err := conn.Write(append(framed, query...)); err != nil {
		return 0, err
	}

	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return 0, err
	}
	answer := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, answer); err != nil {
		return 0, err
	}

	if err := checkAnswer(answer, id); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

func buildQuery(name string) ([]byte, uint16, error) {
	n, err := dnsmessage.NewName(dnsName(name))
	if err != nil {
		return nil, 0, fmt.Errorf("%q is not a name that can be looked up: %w", name, err)
	}

	id := uint16(rand.Uint32())
	msg := dnsmessage.Message{
		ID: id, RecursionDesired: true,
		Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	b, err := msg.Pack()
	return b, id, err
}

func dnsName(name string) string {
	if name == "" || name[len(name)-1] != '.' {
		return name + "."
	}
	return name
}

var errOtherQuery = fmt.Errorf("%w: a reply to another query", ErrAnswer)

func checkAnswer(b []byte, id uint16) error {
	var msg dnsmessage.Message
	if err := msg.Unpack(b); err != nil {
		return fmt.Errorf("%w: %v", ErrAnswer, err)
	}

	switch {
	case msg.ID != id || !msg.Response:
		return errOtherQuery
	case msg.RCode != dnsmessage.RCodeSuccess:
		return fmt.Errorf("%w: %s", ErrAnswer, msg.RCode)
	}

	for _, a := range msg.Answers {
		if a.Header.Type == dnsmessage.TypeA {
			return nil
		}
	}
	return fmt.Errorf("%w: no address in the answer", ErrAnswer)
}
