// Package hub is where a sentinel finds belfry before it has enrolled
// (docs/05, "Enrolment"): the reference deployment, unless the build or
// `sentinel enrol --hub` says otherwise.
package hub

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Default is the hub a sentinel enrols with when given none. A deployment
// that builds its own sentinels sets it with
// -ldflags "-X github.com/jroedel/belfry/app/sentinel/hub.Default=belfry.example.org".
var Default = "belfry.schoenstatt-fathers.us"

// Parse turns what a person typed into belfry's base URL. A bare host name
// means HTTPS. Plain HTTP is allowed only to this machine, for development:
// anywhere else it would send the enrolment code and every report in the
// clear.
func Parse(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = Default
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}

	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%q is not a host name or an address belfry can be reached at", raw)
	}

	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, fmt.Errorf("plain http is only for belfry on this machine; use https://%s", u.Host)
		}
	default:
		return nil, fmt.Errorf("belfry is reached over https, not %s", u.Scheme)
	}

	u.Path, u.RawQuery, u.Fragment = "", "", ""
	return u, nil
}
