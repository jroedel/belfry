package sentinel

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jroedel/belfry/business/wire"
)

// trustOwnClock is how far the sentinel's clock may be from belfry's before
// it signs with belfry's time instead (docs/05, "Reaching belfry").
const trustOwnClock = time.Minute

// Client speaks the protocol to one belfry, signing every request.
type Client struct {
	base *url.URL
	http *http.Client
	// poll is for a commands request belfry may hold open, which outlasts
	// http's timeout; its context bounds it instead.
	poll *http.Client
	id   Identity

	// offset is belfry's clock minus this one, in nanoseconds, once it is
	// more than trustOwnClock; zero while this clock is good.
	offset atomic.Int64
}

// NewClient is a client for an enrolled sentinel.
func NewClient(base *url.URL, id Identity) *Client {
	return &Client{base: base, http: &http.Client{Timeout: 30 * time.Second}, poll: &http.Client{}, id: id}
}

// Now is the time to sign and stamp with: this machine's, corrected by
// belfry's when the two disagree by more than a minute.
func (c *Client) Now() time.Time { return time.Now().Add(time.Duration(c.offset.Load())) }

// OffsetMS is how far this machine's clock is from belfry's, as a batch
// reports it: zero when it is trusted.
func (c *Client) OffsetMS() int64 { return -time.Duration(c.offset.Load()).Milliseconds() }

// learnClock reads belfry's time from an answer's Date header, and starts or
// stops correcting this clock by it.
func (c *Client) learnClock(resp *http.Response, sent time.Time) {
	theirs, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return
	}

	// Date has whole seconds; a second of slack keeps a good clock from
	// flapping in and out of correction.
	off := theirs.Sub(sent)
	if off > trustOwnClock+time.Second || off < -trustOwnClock-time.Second {
		c.offset.Store(int64(off))
		return
	}
	c.offset.Store(0)
}

// ProtocolError is belfry refusing a request, with what it said.
type ProtocolError struct {
	Status  int
	Message string
}

func (e *ProtocolError) Error() string {
	return fmt.Sprintf("belfry answered %d: %s", e.Status, e.Message)
}

// do sends one request and decodes the answer into out. Signed requests
// that are refused for their time are tried once more with belfry's clock.
func (c *Client) do(ctx context.Context, method, path string, body []byte, gz, signed bool, out any) error {
	return c.doWith(ctx, c.http, method, path, body, gz, signed, out)
}

func (c *Client) doWith(ctx context.Context, hc *http.Client, method, path string, body []byte, gz, signed bool, out any) error {
	err := c.once(ctx, hc, method, path, body, gz, signed, out)

	if pe, ok := errors.AsType[*ProtocolError](err); ok && pe.Status == http.StatusUnauthorized && signed && c.offset.Load() != 0 {
		return c.once(ctx, hc, method, path, body, gz, signed, out)
	}
	return err
}

func (c *Client) once(ctx context.Context, hc *http.Client, method, path string, body []byte, gz, signed bool, out any) error {
	if gz {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		zw.Write(body)
		zw.Close()
		body = buf.Bytes()
	}

	// The query is kept apart from the path, which JoinPath would escape
	// it into; the signature covers both, as the request line has them.
	p, query, _ := strings.Cut(path, "?")
	u := c.base.JoinPath(p)
	u.RawQuery = query

	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "belfry-sentinel")
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}

	sent := time.Now()
	if signed {
		req.Header.Set("Authorization", wire.Sign(c.id.Signer(), c.id.Sentinel, c.Now(), method, path, body))
	}

	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("reaching belfry: %w", err)
	}
	defer resp.Body.Close()

	c.learnClock(resp, sent)

	answer, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("reading belfry's answer: %w", err)
	}

	if resp.StatusCode/100 != 2 {
		var p wire.Problem
		if json.Unmarshal(answer, &p) != nil || p.Message == "" {
			p.Message = http.StatusText(resp.StatusCode)
		}
		return &ProtocolError{Status: resp.StatusCode, Message: p.Message}
	}

	if out == nil {
		return nil
	}
	if err := json.Unmarshal(answer, out); err != nil {
		return fmt.Errorf("belfry's answer is not what this sentinel expects: %w", err)
	}
	return nil
}

// Batch sends a batch and returns what belfry has stored.
func (c *Client) Batch(ctx context.Context, b wire.Batch) (wire.BatchAnswer, error) {
	body, err := json.Marshal(b)
	if err != nil {
		return wire.BatchAnswer{}, err
	}

	var ans wire.BatchAnswer
	err = c.do(ctx, http.MethodPost, wire.PathBatch, body, true, true, &ans)
	return ans, err
}

// Commands asks belfry what to do. wait is how many seconds belfry may hold
// the request for a command to appear; 0 answers at once.
func (c *Client) Commands(ctx context.Context, wait int) (wire.CommandsAnswer, error) {
	var ans wire.CommandsAnswer
	path := wire.PathCommands + "?wait=" + strconv.Itoa(wait)
	if wait <= 0 {
		err := c.do(ctx, http.MethodGet, path, nil, false, true, &ans)
		return ans, err
	}

	// belfry answers within wait seconds; the rest is for the answer to
	// get here.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(wait)*time.Second+20*time.Second)
	defer cancel()
	err := c.doWith(ctx, c.poll, http.MethodGet, path, nil, false, true, &ans)
	return ans, err
}

// Ack sends the sentinel's answers to its commands.
func (c *Client) Ack(ctx context.Context, acks []wire.Ack) error {
	body, err := json.Marshal(wire.AckRequest{Acks: acks})
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, wire.PathAck, body, false, true, nil)
}

// Moved drops the connections kept open to belfry, so the next request
// dials again and takes the machine's routes as they are now: after a
// connect with path: all has moved everything onto a new connection.
func (c *Client) Moved() {
	c.http.CloseIdleConnections()
	c.poll.CloseIdleConnections()
}

// SyncClock asks belfry the time, so a sentinel with a bad clock signs its
// first batch with a good one.
func (c *Client) SyncClock(ctx context.Context) error {
	return c.do(ctx, http.MethodGet, wire.PathTime, nil, false, false, &wire.TimeAnswer{})
}

// Retired reports whether err is belfry saying this sentinel was retired
// (docs/05, "Retiring"): the one refusal a sentinel acts on rather than
// retries.
func Retired(err error) bool {
	pe, ok := errors.AsType[*ProtocolError](err)
	return ok && pe.Status == http.StatusGone
}

// Goodbye tells belfry this sentinel is being uninstalled, so belfry
// retires it. One already retired is no error.
func (c *Client) Goodbye(ctx context.Context) error {
	err := c.do(ctx, http.MethodPost, wire.PathRetire, nil, false, true, nil)
	if Retired(err) {
		return nil
	}
	return err
}
