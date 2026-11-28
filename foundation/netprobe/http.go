package netprobe

import (
	"context"
	"io"
	"net/http"
	"time"
)

// HTTPResult is what an HTTP probe saw.
type HTTPResult struct {
	Took   time.Duration
	Status int

	// Location is where a redirect pointed, which for a captive portal is
	// its sign-in page.
	Location string
}

// HTTP fetches url once, without following a redirect, and returns the
// status and how long the response took. client is the one to use, with
// its own transport so one probe's connection is not reused by the next;
// nil makes one.
//
// A status other than the one expected is not an error here: telling a
// captive portal's 302 from a 204 is the caller's to do.
func HTTP(ctx context.Context, client *http.Client, url string) (HTTPResult, error) {
	ctx, cancel := withTimeout(ctx)
	defer cancel()

	if client == nil {
		client = &http.Client{Transport: &http.Transport{DisableKeepAlives: true, Proxy: nil}}
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return HTTPResult{}, err
	}
	req.Header.Set("User-Agent", "belfry-sentinel-probe")

	start := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		return HTTPResult{}, err
	}
	defer resp.Body.Close()

	// A little of the body is read, not all of it: a portal's page can be
	// large, and only the status and the time to it matter.
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))

	return HTTPResult{Took: time.Since(start), Status: resp.StatusCode, Location: resp.Header.Get("Location")}, nil
}
