package main

import (
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type config struct {
	token         string
	accountsFile  string
	imapHost      string
	imapPort      int
	imapStartTLS  bool
	imapSSL       bool
	imapSSLVerify bool
	listenAddr    string
	listenPort    int
	minLength     int
	imapTimeout   time.Duration
}

func configFromEnv() (*config, error) {
	c := &config{
		token:        os.Getenv("PWAPI_TOKEN"),
		accountsFile: envOr("PWAPI_ACCOUNTS_FILE", "/config/postfix-accounts.cf"),
		minLength:    8,
		listenAddr:   envOr("PWAPI_LISTEN_ADDR", "0.0.0.0"),
	}
	var err error
	if c.imapHost, c.imapPort, c.imapStartTLS, c.imapSSL, err =
		parseImapURL(envOr("PWAPI_IMAP_URL", "imap://mail:143")); err != nil {
		return nil, err
	}
	if c.listenPort, err = envInt("PWAPI_LISTEN_PORT", 8080); err != nil {
		return nil, err
	}
	if c.minLength, err = envInt("PWAPI_MIN_LENGTH", 8); err != nil {
		return nil, err
	}
	if c.imapTimeout, err = envDuration("PWAPI_IMAP_TIMEOUT", 15*time.Second); err != nil {
		return nil, err
	}
	c.imapSSLVerify = os.Getenv("PWAPI_IMAP_SSL_VERIFY") == "1"
	if c.token == "" {
		return nil, errTokenRequired
	}
	return c, nil
}

// parseImapURL reads the Dovecot endpoint from PWAPI_IMAP_URL. The scheme
// selects the transport, mirroring Roundcube's imap_host dialect:
//
//	imap://host[:port]  plaintext (default port 143)
//	tls://host[:port]   STARTTLS before LOGIN (default port 143)
//	ssl://host[:port]   implicit TLS, aka imaps (default port 993)
func parseImapURL(raw string) (host string, port int, startTLS, sslMode bool, err error) {
	u, perr := url.Parse(raw)
	if perr != nil {
		return "", 0, false, false, fmt.Errorf("PWAPI_IMAP_URL: %w", perr)
	}
	switch u.Scheme {
	case "imap":
	case "tls":
		startTLS = true
	case "ssl":
		sslMode = true
	default:
		return "", 0, false, false, fmt.Errorf("PWAPI_IMAP_URL: scheme %q unsupported (use imap://, tls:// or ssl://)", u.Scheme)
	}
	host = u.Hostname()
	if host == "" {
		return "", 0, false, false, fmt.Errorf("PWAPI_IMAP_URL: missing host in %q", raw)
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", 0, false, false, fmt.Errorf("PWAPI_IMAP_URL: only scheme://host[:port] is accepted, got %q", raw)
	}
	p := u.Port()
	if p == "" {
		port = 143
		if sslMode {
			port = 993
		}
		return host, port, startTLS, sslMode, nil
	}
	port, err = strconv.Atoi(p)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false, false, fmt.Errorf("PWAPI_IMAP_URL: bad port in %q", raw)
	}
	return host, port, startTLS, sslMode, nil
}

var errTokenRequired = &configError{"PWAPI_TOKEN is required"}

type configError struct{ msg string }

func (e *configError) Error() string { return e.msg }

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func envInt(name string, def int) (int, error) {
	v := os.Getenv(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, &configError{name + ": invalid integer: " + v}
	}
	if n <= 0 {
		return 0, &configError{name + ": must be positive"}
	}
	return n, nil
}

func envDuration(name string, def time.Duration) (time.Duration, error) {
	v := os.Getenv(name)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, &configError{name + ": invalid duration: " + v}
	}
	return d, nil
}

// userRe matches the addresses the FILE provisioner accepts. DMS itself
// normalizes to lowercase; keep the pattern deliberately simple.
var userRe = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+$`)

type bridge struct {
	cfg   config
	imap  imapChecker
	mutex sync.Mutex // read -> verify -> write must not interleave
}

func newBridge(cfg config) *bridge {
	return &bridge{
		cfg: cfg,
		imap: imapChecker{
			host:      cfg.imapHost,
			port:      cfg.imapPort,
			startTLS:  cfg.imapStartTLS,
			sslMode:   cfg.imapSSL,
			sslVerify: cfg.imapSSLVerify,
			timeout:   cfg.imapTimeout,
		},
	}
}

// healthy: the accounts file must exist, be readable and writable — the two
// realistic failures are a dropped volume mount and a uid mismatch.
func (b *bridge) healthy() bool {
	f, err := os.OpenFile(b.cfg.accountsFile, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// change implements the documented outcome ladder: format -> length ->
// (under lock) user exists -> IMAP verify -> atomic write.
func (b *bridge) change(user, curpass, newpass string) (int, string) {
	if !userRe.MatchString(user) {
		return 400, "invalid user"
	}
	if len(newpass) < b.cfg.minLength {
		return 400, "password too short"
	}

	newHash, err := makeHash(newpass)
	if err != nil {
		slog.Error("hashing failed", "err", err)
		return 500, "internal error"
	}

	b.mutex.Lock()
	defer b.mutex.Unlock()

	lines, err := readLines(b.cfg.accountsFile)
	if err != nil {
		return 503, "accounts file unavailable"
	}
	if !accountsContain(lines, user) {
		return 404, "user unknown"
	}
	if !b.imap.loginOK(user, curpass) {
		return 403, "authentication failed"
	}
	updated := replacePassword(lines, user, newHash)
	var sb strings.Builder
	for _, l := range updated {
		sb.WriteString(l)
	}
	if err := writeAtomic(b.cfg.accountsFile, sb.String()); err != nil {
		return 503, "accounts file unavailable"
	}
	return 200, "ok"
}

func accountsContain(lines []string, user string) bool {
	target := strings.ToLower(user)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		login := trimmed
		if i := strings.Index(trimmed, "|"); i >= 0 {
			login = trimmed[:i]
		}
		if strings.ToLower(strings.TrimSpace(login)) == target {
			return true
		}
	}
	return false
}
