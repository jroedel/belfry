// Package page holds what this app puts in its response headers, and later in
// a <head>.
//
// It sits one layer above foundation/ because a policy is a product decision
// rather than plumbing: what may be cached, what a page is allowed to load.
// foundation/web.SecureHeaders takes the policy as a value for that reason.
package page

import (
	"net/http"
	"slices"
	"strings"

	"github.com/jroedel/belfry/foundation/oauth"
	"github.com/jroedel/belfry/foundation/web"
)

// hsts is sent on every response, so HTTPS does not depend on the .htaccess
// staying correct.
const hsts = "max-age=31536000; includeSubDomains"

// Policy is the whole header policy for belfry as it stands: a holding page
// and its stylesheet. (Copied from sum-app, without its mock-up and brand
// pages.)
//
// One script is allowed, live.js from this site, which keeps a page's live
// parts current by polling small HTML fragments (docs/09 asks for minimal
// JavaScript); nothing inline. Forms post only to this site (form-action
// 'self'). A page that needs more widens this by a line here that names
// what it needs.
//
// The deploy's public check (scripts/deploy-ci) looks for a
// Content-Security-Policy on / to prove the page was answered by belfry and not
// by Apache, and the route tests hold "default-src 'none'" first.
func Policy() web.PolicyFor {
	app := web.Policy{
		ContentSecurityPolicy: csp(),
		ReferrerPolicy:        "same-origin",
		CacheControl:          "no-store",
		FrameOptions:          "DENY",
		StrictTransport:       hsts,
	}

	return func(r *http.Request) web.Policy {
		// The page where a person approves an MCP client answers the
		// client by redirecting to it after its form is sent, and
		// form-action governs that redirect too. That one page may
		// send its form's answer to the client's own redirect URI.
		if r.Method == http.MethodGet && r.URL.Path == "/oauth/authorize" {
			if origin := oauth.Origin(r.URL.Query().Get("redirect_uri")); origin != "" {
				p := app
				p.ContentSecurityPolicy = csp("form-action 'self' " + origin)
				return p
			}
		}
		return app
	}
}

// csp is the app's Content-Security-Policy with extra directives. One that
// names a directive already present (style-src) replaces it rather than
// adding a second, which a browser would ignore.
func csp(extra ...string) string {
	directives := []string{
		"default-src 'none'",
		"style-src 'self'",
		"font-src 'self'",
		"img-src 'self'",
		// live.js, the one script, and the fragments it fetches from
		// this site (docs/09, "Live updates"). No inline script, so a
		// name a sentinel heard can't become one.
		"script-src 'self'",
		"connect-src 'self'",
		// The sign-in pages post to this site, and nowhere else.
		"form-action 'self'",
		"base-uri 'none'",
		"frame-ancestors 'none'",
	}

	for _, e := range extra {
		name, _, _ := strings.Cut(e, " ")
		i := slices.IndexFunc(directives, func(d string) bool { return strings.HasPrefix(d, name+" ") })
		if i >= 0 {
			directives[i] = e
		} else {
			directives = append(directives, e)
		}
	}

	return strings.Join(directives, "; ")
}
