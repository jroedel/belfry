package hub_test

import (
	"testing"

	"github.com/jroedel/belfry/app/sentinel/hub"
)

func TestParse(t *testing.T) {
	for in, want := range map[string]string{
		"":                            "https://" + hub.Default,
		"belfry.example.org":          "https://belfry.example.org",
		"https://belfry.example.org/": "https://belfry.example.org",
		"http://localhost:8470":       "http://localhost:8470",
		"http://127.0.0.1:8470":       "http://127.0.0.1:8470",
		"http://[::1]:8470":           "http://[::1]:8470",
	} {
		u, err := hub.Parse(in)
		if err != nil || u.String() != want {
			t.Errorf("Parse(%q) = %v, %v; want %s", in, u, err, want)
		}
	}
}

// Plain http anywhere but this machine would send the enrolment code and
// every report in the clear.
func TestParseRefusesPlainHTTPElsewhere(t *testing.T) {
	for _, in := range []string{"http://belfry.example.org", "http://192.0.2.10:8470", "ftp://belfry.example.org", "https://"} {
		if u, err := hub.Parse(in); err == nil {
			t.Errorf("Parse(%q) = %v; want a refusal", in, u)
		}
	}
}
