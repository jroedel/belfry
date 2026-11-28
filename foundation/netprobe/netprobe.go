// Package netprobe measures a network from inside it with small, ordinary
// requests: an ICMP echo, a DNS query in the clear and over TLS, an HTTP
// GET, and an NTP exchange. Each sends one request, times it, and checks
// that the answer is the kind that was asked for; none follows up, retries,
// or looks at anything beyond the one exchange.
//
// What to probe, how often, and what a result means are the caller's.
package netprobe

import (
	"context"
	"errors"
	"time"
)

// Timeout is how long a probe waits when its context has no deadline.
const Timeout = 5 * time.Second

// ErrAnswer is an answer that came back but was not the one asked for: a
// DNS error code, a reply to another query, an NTP server that isn't
// synchronised.
var ErrAnswer = errors.New("an unexpected answer")

// withTimeout gives ctx a deadline when it has none.
func withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, Timeout)
}
