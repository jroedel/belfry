package page

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// A directive named again replaces the app's rather than being added beside
// it: with two style-src directives a browser uses the first and ignores the
// second, so a page's own exception would silently not apply.
func TestCSPReplacesADirectiveRatherThanRepeatingIt(t *testing.T) {
	got := csp("style-src 'self' 'unsafe-inline'", "script-src 'self'")

	if n := strings.Count(got, "style-src"); n != 1 {
		t.Fatalf("style-src appears %d times in %q", n, got)
	}

	if !strings.Contains(got, "style-src 'self' 'unsafe-inline'") || !strings.Contains(got, "script-src 'self'") {
		t.Errorf("csp = %q", got)
	}

	if !strings.HasPrefix(got, "default-src 'none'") {
		t.Errorf("csp = %q; the deploy's check needs default-src 'none' first", got)
	}
}

// The one script a page may run is live.js, from this site: nothing
// inline, nothing evaluated, nothing from elsewhere, so text a sentinel
// reported can never run as a script in a person's browser.
func TestPolicyAllowsOnlyThisSitesScript(t *testing.T) {
	policy := Policy()

	for _, path := range []string{"/", "/healthz", "/style.css"} {
		p := policy(httptest.NewRequest("GET", path, nil))

		for d := range strings.SplitSeq(p.ContentSecurityPolicy, "; ") {
			name, _, _ := strings.Cut(d, " ")
			if (name == "script-src" || name == "connect-src") && d != name+" 'self'" {
				t.Errorf("%s: %q allows more than this site", path, d)
			}
		}
		if !strings.Contains(p.ContentSecurityPolicy, "script-src 'self'") {
			t.Errorf("%s: Content-Security-Policy = %q doesn't name live.js's source", path, p.ContentSecurityPolicy)
		}
		if !strings.HasPrefix(p.ContentSecurityPolicy, "default-src 'none'") {
			t.Errorf("%s: Content-Security-Policy = %q", path, p.ContentSecurityPolicy)
		}
	}
}
