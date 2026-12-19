package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// imapChecker verifies credentials with a live IMAP LOGIN against Dovecot.
// A deliberately minimal client: greeting, one tagged LOGIN (optionally over
// STARTTLS), then hang up. No capabilities negotiation, no mailbox commands
// — the fewer protocol surface, the less that can drift between dovecot
// versions.
type imapChecker struct {
	host      string
	port      int
	startTLS  bool
	sslVerify bool
	timeout   time.Duration
}

// loginOK reports whether user/curpass authenticates. All errors (network,
// protocol, timeout) fold into false: the caller only needs yes/no and must
// never see which one it was.
func (c imapChecker) loginOK(user, password string) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(c.host, strconv.Itoa(c.port)), c.timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(c.timeout)); err != nil {
		return false
	}
	r := bufio.NewReader(conn)

	greeting, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(greeting, "* OK") {
		return false
	}
	tc := net.Conn(conn)
	rr := r
	if c.startTLS {
		tc, rr, err = c.startTLSOn(conn, r)
		if err != nil {
			return false
		}
		defer tc.Close()
	}

	fmt.Fprintf(tc, "a1 LOGIN %s %s\r\n", quoteIMAP(user), quoteIMAP(password))
	for {
		line, err := rr.ReadString('\n')
		if err != nil {
			return false
		}
		if strings.HasPrefix(line, "a1 ") {
			return strings.HasPrefix(line, "a1 OK")
		}
		// untagged responses are irrelevant to the LOGIN outcome
	}
}

// startTLSOn issues STARTTLS and returns the upgraded connection. sslVerify
// =false skips certificate checks entirely (internal networks with private
// CAs); true verifies against the system roots.
func (c imapChecker) startTLSOn(conn net.Conn, r *bufio.Reader) (net.Conn, *bufio.Reader, error) {
	fmt.Fprintf(conn, "a0 STARTTLS\r\n")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, nil, err
		}
		if strings.HasPrefix(line, "a0 ") {
			if !strings.HasPrefix(line, "a0 OK") {
				return nil, nil, fmt.Errorf("starttls rejected: %s", strings.TrimSpace(line))
			}
			// Buffered plaintext bytes past our tagged OK would be silently
			// lost across the TLS boundary; no sane server pipelines here,
			// so treat it as a protocol violation instead.
			if r.Buffered() != 0 {
				return nil, nil, fmt.Errorf("unexpected pipelined data at TLS boundary")
			}
			break
		}
	}
	tc := tls.Client(conn, &tls.Config{
		ServerName:         c.host,
		InsecureSkipVerify: !c.sslVerify, //nolint:gosec // explicit operator choice via env
	})
	if err := tc.Handshake(); err != nil {
		return nil, nil, err
	}
	return tc, bufio.NewReader(tc), nil
}

// quoteIMAP renders s as an IMAP quoted string.
func quoteIMAP(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, ch := range s {
		if ch == '"' || ch == '\\' {
			b.WriteByte('\\')
		}
		b.WriteRune(ch)
	}
	b.WriteByte('"')
	return b.String()
}
