package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

// The [db] table comes first so that a test can append a [server] key to
// goodConfig and have it land in [server].
const goodConfig = `
[db]
url = "postgres://belfry:s3cret@db.example.org:5432/belfry"

[mail]
host = "mail.example.org"
from = "belfry@example.org"
password = "mailpass"

[server]
addr = "127.0.0.1:8470"
base_url = "https://belfry.example.org/"
`

const dbOnly = "[db]\nurl = \"postgres://belfry@127.0.0.1/belfry\"\n"

func TestLoadConfigAcceptsAndNormalises(t *testing.T) {
	cfg, err := loadConfig(writeConfig(t, goodConfig))
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Server.BaseURL != "https://belfry.example.org" {
		t.Errorf("base_url = %q, want the trailing slash dropped", cfg.Server.BaseURL)
	}

	if cfg.Server.ShutdownGrace.Duration != 15*time.Second {
		t.Errorf("shutdown grace = %s, want the 15s default", cfg.Server.ShutdownGrace.Duration)
	}
}

// The deploy's pre-flight reads these three lines exactly. If this test has to
// change, deploy/receive.sh changes with it.
func TestSummaryLinesTheDeployReads(t *testing.T) {
	cfg, err := loadConfig(writeConfig(t, goodConfig))
	if err != nil {
		t.Fatal(err)
	}

	got := cfg.summary("abc123")

	for _, want := range []string{
		"listening on   127.0.0.1:8470\n",
		"public address https://belfry.example.org\n",
		"commit         abc123\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("summary is missing %q:\n%s", want, got)
		}
	}
}

// -check's output is printed by the deploy into a public GitHub Actions log,
// so the database URL, which carries the password and names the account,
// never appears in it.
// wifiKey is a [wifi] key for tests: 32 bytes in base64.
const wifiKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

// The Wi-Fi password key is read, named in the summary, and never shown.
func TestTheWiFiKeyIsReadAndNeverShown(t *testing.T) {
	cfg, err := loadConfig(writeConfig(t, goodConfig))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.summary("abc123"); !strings.Contains(got, "wifi passwords can't be saved (no [wifi] key)") {
		t.Errorf("without a key, the summary says:\n%s", got)
	}

	cfg, err = loadConfig(writeConfig(t, goodConfig+"\n[wifi]\nkey_id = \"k1\"\nkey = \""+wifiKey+"\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.summary("abc123")
	if !strings.Contains(got, "wifi passwords encrypted under key k1") || strings.Contains(got, wifiKey) || len(cfg.wifiKey) != 32 {
		t.Errorf("with a key, the summary says:\n%s", got)
	}
}

func TestSummaryNeverShowsTheDatabase(t *testing.T) {
	cfg, err := loadConfig(writeConfig(t, goodConfig))
	if err != nil {
		t.Fatal(err)
	}

	got := cfg.summary("abc123")
	for _, secret := range []string{"s3cret", "db.example.org", "postgres://", "mailpass", "mail.example.org"} {
		if strings.Contains(got, secret) {
			t.Errorf("summary shows %q:\n%s", secret, got)
		}
	}
	if !strings.Contains(got, "database pool  4 connections") {
		t.Errorf("summary does not show the default pool:\n%s", got)
	}
}

func TestLoadConfigRefuses(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{"an unknown key", goodConfig + "\n[nope]\npath = \"x.db\"\n", "nope.path. Check them for a typo"},
		{"no relay for a public address", "[db]\nurl = \"postgres://x@127.0.0.1/x\"\n[server]\naddr = \"127.0.0.1:8470\"\nbase_url = \"https://belfry.example.org\"\n", "needs [mail] host"},
		{"no database", "[server]\naddr = \"127.0.0.1:8470\"\nbase_url = \"https://belfry.example.org\"\n", "needs [db] url"},
		{"a negative pool", strings.Replace(goodConfig, "[mail]", "max_conns = -1\n\n[mail]", 1), "[db] max_conns -1"},
		{"no addr", "[server]\nbase_url = \"https://belfry.example.org\"\n", "needs [server] addr"},
		{"an addr on every interface", "[server]\naddr = \":8470\"\nbase_url = \"https://belfry.example.org\"\n", "loopback only"},
		{"a public addr", "[server]\naddr = \"0.0.0.0:8470\"\nbase_url = \"https://belfry.example.org\"\n", "loopback only"},
		{"a port below 1024", "[server]\naddr = \"127.0.0.1:222\"\nbase_url = \"https://belfry.example.org\"\n", "ports below 1024 are reserved"},
		{"port 0", "[server]\naddr = \"127.0.0.1:0\"\nbase_url = \"https://belfry.example.org\"\n", "write a host and port"},
		{"a port that is not a number", "[server]\naddr = \"127.0.0.1:http\"\nbase_url = \"https://belfry.example.org\"\n", "write a host and port"},
		{"a port past 65535", "[server]\naddr = \"127.0.0.1:70000\"\nbase_url = \"https://belfry.example.org\"\n", "write a host and port"},
		{"no base_url", "[server]\naddr = \"127.0.0.1:8470\"\n", "needs [server] base_url"},
		{"a base_url with a path", "[server]\naddr = \"127.0.0.1:8470\"\nbase_url = \"https://belfry.example.org/home\"\n", "only the scheme and host"},
		{"plain http to a public host", "[server]\naddr = \"127.0.0.1:8470\"\nbase_url = \"http://belfry.example.org\"\n", "must start https://"},
		{"a bad duration", goodConfig + "shutdown_grace = \"soon\"\n", "not a duration"},
		{"a short Wi-Fi key", goodConfig + "\n[wifi]\nkey_id = \"k1\"\nkey = \"c2hvcnQ=\"\n", "isn't 32 bytes in base64"},
		{"a Wi-Fi key with no name", goodConfig + "\n[wifi]\nkey = \"" + wifiKey + "\"\n", "needs [wifi] key_id"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadConfig(writeConfig(t, tt.body))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestLoadConfigAllowsHTTPOnThisMachine(t *testing.T) {
	_, err := loadConfig(writeConfig(t, dbOnly+"[server]\naddr = \"127.0.0.1:8470\"\nbase_url = \"http://localhost:8470\"\n"))
	if err != nil {
		t.Fatal(err)
	}
}

func TestLoadConfigMissingFileSaysWhatToDo(t *testing.T) {
	_, err := loadConfig(filepath.Join(t.TempDir(), "config.toml"))
	if err == nil || !strings.Contains(err.Error(), "copy config.example.toml") {
		t.Fatalf("err = %v, want it to say to copy the example", err)
	}
}

// The example in the repository root must load, so that the first thing a
// new contributor does works.
func TestConfigExampleLoads(t *testing.T) {
	if _, err := loadConfig(filepath.Join("..", "..", "config.example.toml")); err != nil {
		t.Fatal(err)
	}
}
