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
	accountsFiles []string
	imap          endpoint
	imapByDomain  map[string]endpoint
	imapSSLVerify bool
	listenAddr    string
	listenPort    int
	minLength     int
	imapTimeout   time.Duration
}

// endpoint is one parsed Dovecot address.
type endpoint struct {
	host     string
	port     int
	startTLS bool
	sslMode  bool
}

func configFromEnv() (*config, error) {
	c := &config{
		token:      os.Getenv("PWAPI_TOKEN"),
		minLength:  8,
		listenAddr: envOr("PWAPI_LISTEN_ADDR", "0.0.0.0"),
	}
	var err error
	if c.accountsFiles, err = parseAccountsFiles(envOr("PWAPI_ACCOUNTS_FILE", "/config/postfix-accounts.cf")); err != nil {
		return nil, err
	}
	if c.imap.host, c.imap.port, c.imap.startTLS, c.imap.sslMode, err =
		parseImapURL(envOr("PWAPI_IMAP_URL", "imap://mail:143")); err != nil {
		return nil, err
	}
	if c.imapByDomain, err = parseDomainEndpoints(os.Getenv("PWAPI_IMAP_URL_BY_DOMAIN")); err != nil {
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

// parseAccountsFiles accepts a comma-separated list. With several files the
// bridge fans every change out to all of them, which is how a single Roundcube
// can front several DMS instances while their accounts files stay identical.
func parseAccountsFiles(raw string) ([]string, error) {
	var files []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, &configError{"PWAPI_ACCOUNTS_FILE: empty path in list"}
		}
		if seen[part] {
			continue
		}
		seen[part] = true
		files = append(files, part)
	}
	if len(files) == 0 {
		return nil, &configError{"PWAPI_ACCOUNTS_FILE: no paths"}
	}
	return files, nil
}

// parseDomainEndpoints reads PWAPI_IMAP_URL_BY_DOMAIN, a semicolon-separated
// list of domain=url pairs (e.g. "m15.test=tls://mail15:143;m16.test=ssl://mail16:993").
// Login verification for user@<domain> goes to that domain's server; anything
// unmapped falls back to PWAPI_IMAP_URL.
func parseDomainEndpoints(raw string) (map[string]endpoint, error) {
	if raw == "" {
		return nil, nil
	}
	out := map[string]endpoint{}
	for _, pair := range strings.Split(raw, ";") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			return nil, &configError{"PWAPI_IMAP_URL_BY_DOMAIN: empty entry"}
		}
		domain, rawURL, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(domain) == "" {
			return nil, &configError{"PWAPI_IMAP_URL_BY_DOMAIN: expected domain=url, got " + pair}
		}
		var ep endpoint
		var err error
		if ep.host, ep.port, ep.startTLS, ep.sslMode, err = parseImapURL(strings.TrimSpace(rawURL)); err != nil {
			return nil, err
		}
		out[strings.ToLower(strings.TrimSpace(domain))] = ep
	}
	return out, nil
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
	cfg      config
	checkers map[string]imapChecker // by login domain
	fallback imapChecker
	mutex    sync.Mutex // read -> verify -> write must not interleave
}

func newBridge(cfg config) *bridge {
	b := &bridge{cfg: cfg, checkers: map[string]imapChecker{}}
	for domain, ep := range cfg.imapByDomain {
		b.checkers[domain] = checkerFor(cfg, ep)
	}
	b.fallback = checkerFor(cfg, cfg.imap)
	return b
}

func checkerFor(cfg config, ep endpoint) imapChecker {
	return imapChecker{
		host:      ep.host,
		port:      ep.port,
		startTLS:  ep.startTLS,
		sslMode:   ep.sslMode,
		sslVerify: cfg.imapSSLVerify,
		timeout:   cfg.imapTimeout,
	}
}

// checker picks the verifier for user@domain.
func (b *bridge) checker(user string) imapChecker {
	if _, domain, ok := strings.Cut(user, "@"); ok {
		if c, found := b.checkers[strings.ToLower(domain)]; found {
			return c
		}
	}
	return b.fallback
}

// healthy: every accounts file must exist, be readable and writable — the two
// realistic failures are a dropped volume mount and a uid mismatch.
func (b *bridge) healthy() bool {
	for _, path := range b.cfg.accountsFiles {
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			return false
		}
		_ = f.Close()
	}
	return true
}

// change implements the documented outcome ladder: format -> length ->
// (under lock) user exists in every file -> IMAP verify on the user's domain
// server -> atomic write, fanned out to all accounts files.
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

	perFile := make([][]string, len(b.cfg.accountsFiles))
	for i, path := range b.cfg.accountsFiles {
		lines, err := readLines(path)
		if err != nil {
			return 503, "accounts file unavailable"
		}
		if !accountsContain(lines, user) {
			return 404, "user unknown"
		}
		perFile[i] = lines
	}
	if !b.checker(user).loginOK(user, curpass) {
		return 403, "authentication failed"
	}
	for i, path := range b.cfg.accountsFiles {
		var sb strings.Builder
		for _, l := range replacePassword(perFile[i], user, newHash) {
			sb.WriteString(l)
		}
		if err := writeAtomic(path, sb.String()); err != nil {
			// Files can diverge only on an I/O failure; DMS changedetector
			// retries are harmless because re-applying the same hash is a no-op.
			slog.Error("write failed", "file", path, "err", err)
			return 503, "accounts file unavailable"
		}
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
