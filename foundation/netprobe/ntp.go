package netprobe

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// ntpEpoch is 1900-01-01, where NTP's timestamps count from.
var ntpEpoch = time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC)

// NTPResult is what one NTP exchange measured.
type NTPResult struct {
	// Offset is how far this machine's clock is from the server's:
	// positive when this one is behind.
	Offset time.Duration

	// Took is the round trip, less the time the server held the request.
	Took time.Duration

	Stratum uint8
}

// NTP asks server (host:port, port 123 usually) the time with one SNTP
// request (RFC 4330) and works out this clock's offset from it. A server
// that says it is unsynchronised (stratum 0 or 16, or leap indicator 3)
// is ErrAnswer, since its time says nothing.
func NTP(ctx context.Context, server string) (NTPResult, error) {
	ctx, cancel := withTimeout(ctx)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return NTPResult{}, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}

	// Version 4, client mode. The transmit time goes in the request, and a
	// genuine answer echoes it back as its origin time.
	req := make([]byte, 48)
	req[0] = 4<<3 | 3
	t1 := time.Now()
	sent := toNTP(t1)
	binary.BigEndian.PutUint64(req[40:], sent)

	if _, err := conn.Write(req); err != nil {
		return NTPResult{}, err
	}

	resp := make([]byte, 48)
	n, err := conn.Read(resp)
	t4 := time.Now()
	if err != nil {
		return NTPResult{}, err
	}

	leap, mode, stratum := resp[0]>>6, resp[0]&7, resp[1]
	switch {
	case n < 48:
		return NTPResult{}, fmt.Errorf("%w: %d bytes", ErrAnswer, n)
	case mode != 4:
		return NTPResult{}, fmt.Errorf("%w: mode %d", ErrAnswer, mode)
	case binary.BigEndian.Uint64(resp[24:]) != sent:
		return NTPResult{}, fmt.Errorf("%w: a reply to another request", ErrAnswer)
	case leap == 3 || stratum == 0 || stratum > 15:
		return NTPResult{}, fmt.Errorf("%w: the server is not synchronised", ErrAnswer)
	}

	t2 := fromNTP(binary.BigEndian.Uint64(resp[32:]))
	t3 := fromNTP(binary.BigEndian.Uint64(resp[40:]))

	return NTPResult{
		Offset:  (t2.Sub(t1) + t3.Sub(t4)) / 2,
		Took:    t4.Sub(t1) - t3.Sub(t2),
		Stratum: stratum,
	}, nil
}

func toNTP(t time.Time) uint64 {
	d := t.Sub(ntpEpoch)
	secs := uint64(d / time.Second)
	frac := uint64(d%time.Second) << 32 / uint64(time.Second)
	return secs<<32 | frac
}

func fromNTP(v uint64) time.Time {
	secs, frac := v>>32, v&0xffffffff
	return ntpEpoch.Add(time.Duration(secs)*time.Second + time.Duration(frac*uint64(time.Second)>>32))
}
