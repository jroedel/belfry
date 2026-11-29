package main

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/jroedel/belfry/foundation/seal"
)

// config is the whole runtime configuration, read from a TOML file. Copied
// from sum-app.
//
// A file rather than environment variables, because the server is a shared
// hosting account with no systemd: the process is started by a script from
// cron, and a file it reads is the only place a secret can live that is not
// the command line. Secrets reach that file from a person's machine
// (make secrets-install), never through GitHub (docs/15-ci-cd.md, "Secrets").
//
// Every field is tagged. The decoder matches keys case-insensitively, so
// `shutdown_grace` would not find `ShutdownGrace`, and because an unknown key
// is a startup error here, an untagged field would turn a correct file into a
// refusal to start. (From stewards.)
type config struct {
	Server struct {
		// Addr is where the process listens: the loopback port the
		// .htaccess on the server proxies to.
		Addr string `toml:"addr"`

		// BaseURL is the public address, https://belfry.example.org in
		// production. Taken from here and never from the request, because
		// behind the host's Apache proxy the Host header is the loopback. The
		// deploy's pre-flight checks it, after a stale base URL once sent
		// mass-intentions' sign-in links to a dead host.
		BaseURL       string   `toml:"base_url"`
		ShutdownGrace duration `toml:"shutdown_grace"`
	} `toml:"server"`

	DB struct {
		// URL is the Postgres connection URL. A secret: it carries the
		// password, so -check never prints it.
		URL string `toml:"url"`

		// MaxConns caps the pool. Shared hosting limits connections per
		// account (docs/02), so the default is small.
		MaxConns int32 `toml:"max_conns"`
	} `toml:"db"`

	// Mail is the authenticated SMTP relay sign-in codes go through
	// (docs/03), the same one drop-in forms uses. Left out, mail is written to
	// the log instead, which is allowed only when the public address is this
	// machine.
	Mail struct {
		Host     string `toml:"host"`
		Port     int    `toml:"port"`
		User     string `toml:"user"`
		Password string `toml:"password"`
		From     string `toml:"from"`
		FromName string `toml:"from_name"`
	} `toml:"mail"`

	// Bootstrap holds the one-time secret that makes the first owner
	// (docs/03, "The first owner"). Empty turns the page off.
	Bootstrap struct {
		Secret string `toml:"secret"`
	} `toml:"bootstrap"`

	Log struct {
		Level string `toml:"level"`
		File  string `toml:"file"`
	} `toml:"log"`

	// WiFi holds the key that encrypts saved Wi-Fi passwords (docs/05,
	// "Credentials"). A secret, never in the database or a dump, so a
	// dump holds no readable password. KeyID names it; each password keeps
	// the name of the key it was encrypted under. Left out, no password
	// can be saved, and the console says so.
	WiFi struct {
		KeyID string `toml:"key_id"`
		Key   string `toml:"key"`
	} `toml:"wifi"`

	// wifiKey is Key decoded, once loadConfig has checked it.
	wifiKey []byte
}

// devMail reports whether mail goes to the log rather than a relay.
func (c config) devMail() bool { return c.Mail.Host == "" }

// keyName is a [wifi] key_id.
var keyName = regexp.MustCompile(`^[A-Za-z0-9-]{1,16}$`)

// defaultMaxConns is the pool's size when [db] max_conns is unset.
const defaultMaxConns = 4

// minPort is the lowest port an ordinary account may listen on. Below it,
// Linux lets only root (or a process granted CAP_NET_BIND_SERVICE) bind, and
// nothing on a shared hosting account is either.
const minPort = 1024

// duration is a time.Duration that TOML can read as "15s".
type duration struct{ time.Duration }

func (d *duration) UnmarshalText(text []byte) error {
	parsed, err := time.ParseDuration(string(text))
	if err != nil {
		return fmt.Errorf("%q is not a duration; write it like 15s or 2m", text)
	}

	d.Duration = parsed

	return nil
}

// loadConfig reads and validates the file, or explains what is wrong with it.
//
// An unrecognised key is an error rather than a warning: a mistyped key that
// is silently accepted is a setting that looks configured and is not.
func loadConfig(path string) (config, error) {
	var cfg config

	md, err := toml.DecodeFile(path, &cfg)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, fmt.Errorf("there is no config file at %s; copy config.example.toml to %s and edit it", path, path)
		}

		return cfg, fmt.Errorf("reading %s: %w", path, err)
	}

	if keys := md.Undecoded(); len(keys) > 0 {
		names := make([]string, len(keys))
		for i, k := range keys {
			names[i] = k.String()
		}

		return cfg, fmt.Errorf("%s has settings this binary does not know: %s. Check them for a typo", path, strings.Join(names, ", "))
	}

	// Required, with no default port. Other projects may share this hosting
	// account and the ports on it, so a default would one day be somebody else's
	// port, and the deploy's pre-flight must find the port the .htaccess
	// names written down rather than assumed.
	host, portText, err := net.SplitHostPort(cfg.Server.Addr)
	port, portErr := strconv.Atoi(portText)
	switch {
	case cfg.Server.Addr == "":
		return cfg, fmt.Errorf("%s needs [server] addr, the loopback address to listen on, such as 127.0.0.1:8470", path)
	case err != nil || portErr != nil || port < 1 || port > 65535:
		return cfg, fmt.Errorf("%s has [server] addr %q; write a host and port, such as 127.0.0.1:8470", path, cfg.Server.Addr)
	case !isLoopback(host):
		// Apache is the only way in. A port open on every interface would
		// be a second front door with no TLS in front of it.
		return cfg, fmt.Errorf("%s has [server] addr %q; listen on the loopback only, such as 127.0.0.1:8470", path, cfg.Server.Addr)
	case port < minPort:
		// Refused here rather than at bind, because here is the deploy's
		// pre-flight, while the old binary still serves. The first deploy
		// got as far as the bind with port 222 (the account's SSH port,
		// written into APP_PORT by mistake): "permission denied", after the
		// swap, with nothing to roll back to.
		return cfg, fmt.Errorf("%s has [server] addr %q; ports below %d are reserved for the server's administrator and cannot be opened by this account. Choose a free one with make prod-ports, put it in APP_PORT, and run make secrets-install", path, cfg.Server.Addr, minPort)
	}

	base, err := url.Parse(cfg.Server.BaseURL)
	switch {
	case cfg.Server.BaseURL == "":
		return cfg, fmt.Errorf("%s needs [server] base_url, the public address, such as https://belfry.example.org", path)
	case err != nil || base.Host == "" || (base.Path != "" && base.Path != "/") || base.RawQuery != "":
		return cfg, fmt.Errorf("%s has [server] base_url %q; write only the scheme and host, such as https://belfry.example.org", path, cfg.Server.BaseURL)
	case base.Scheme != "https" && !(base.Scheme == "http" && isLoopback(base.Hostname())):
		// http only for a developer's own machine.
		return cfg, fmt.Errorf("%s has [server] base_url %q; it must start https:// unless it is this machine", path, cfg.Server.BaseURL)
	}

	cfg.Server.BaseURL = base.Scheme + "://" + base.Host

	switch {
	case cfg.DB.URL == "":
		return cfg, fmt.Errorf("%s needs [db] url, the Postgres database, such as postgres://belfry:password@127.0.0.1:5432/belfry", path)
	case cfg.DB.MaxConns < 0:
		return cfg, fmt.Errorf("%s has [db] max_conns %d; leave it out for %d, or write a positive number", path, cfg.DB.MaxConns, defaultMaxConns)
	case cfg.DB.MaxConns == 0:
		cfg.DB.MaxConns = defaultMaxConns
	}

	if cfg.Mail.Host == "" && !isLoopback(base.Hostname()) {
		// A sign-in code written to a log on the server is a code nobody
		// receives, and a log that holds codes.
		return cfg, fmt.Errorf("%s needs [mail] host: without a relay, sign-in codes are only written to the log, which is allowed only when base_url is this machine", path)
	}
	if cfg.Mail.Host != "" && cfg.Mail.Port == 0 {
		cfg.Mail.Port = 587
	}
	if cfg.Mail.FromName == "" {
		cfg.Mail.FromName = "belfry"
	}

	if cfg.WiFi.Key != "" || cfg.WiFi.KeyID != "" {
		key, err := base64.StdEncoding.DecodeString(cfg.WiFi.Key)
		switch {
		case err != nil || len(key) != seal.KeySize:
			return cfg, fmt.Errorf("%s has a [wifi] key that isn't %d bytes in base64; make one with: head -c %d /dev/urandom | base64", path, seal.KeySize, seal.KeySize)
		case !keyName.MatchString(cfg.WiFi.KeyID):
			return cfg, fmt.Errorf("%s needs [wifi] key_id, a short name for the key such as k1 (letters, digits and hyphens, up to 16)", path)
		}
		cfg.wifiKey = key
	}

	if cfg.Server.ShutdownGrace.Duration == 0 {
		cfg.Server.ShutdownGrace.Duration = 15 * time.Second
	}

	return cfg, nil
}

// summary is what -check prints. It names every setting that decides
// behaviour, and will never name one that is a secret.
//
// The deploy's pre-flight (deploy/receive.sh) reads three of these lines
// exactly: "listening on" must name the port Apache proxies to, "public
// address" the public hostname, and "commit" the commit being deployed.
// Change their wording and change the receiver with it.
func (c config) summary(commit string) string {
	var b strings.Builder

	fmt.Fprintf(&b, "listening on   %s\n", c.Server.Addr)
	fmt.Fprintf(&b, "public address %s\n", c.Server.BaseURL)
	fmt.Fprintf(&b, "log level      %s\n", orElse(c.Log.Level, "info"))
	fmt.Fprintf(&b, "log file       %s\n", orElse(c.Log.File, "(stderr)"))
	fmt.Fprintf(&b, "shutdown grace %s\n", c.Server.ShutdownGrace.Duration)
	fmt.Fprintf(&b, "database pool  %d connections\n", c.DB.MaxConns)
	fmt.Fprintf(&b, "mail           %s\n", map[bool]string{true: "written to the log (this machine only)", false: "through the relay"}[c.devMail()])
	fmt.Fprintf(&b, "bootstrap      %s\n", map[bool]string{true: "off", false: "a secret is set"}[c.Bootstrap.Secret == ""])
	if c.wifiKey == nil {
		fmt.Fprintf(&b, "wifi passwords can't be saved (no [wifi] key)\n")
	} else {
		fmt.Fprintf(&b, "wifi passwords encrypted under key %s\n", c.WiFi.KeyID)
	}
	fmt.Fprintf(&b, "commit         %s\n", commit)

	return b.String()
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}

	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}

func orElse(s, fallback string) string {
	if s == "" {
		return fallback
	}

	return s
}

// openLog returns the destination for log lines, and whether the caller owns
// it. Empty means stderr, which the supervisor on the server redirects into a
// file, so the process never has to know it is being supervised.
func openLog(path string) (*os.File, bool, error) {
	if path == "" {
		return os.Stderr, false, nil
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("opening the log file %s: %w", path, err)
	}

	return f, true, nil
}
